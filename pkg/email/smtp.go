package email

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/smtp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	defaultSMTPHost    = "localhost"
	defaultSMTPTimeout = 15 * time.Second
)

var reservedSMTPHeaders = map[string]bool{
	"from":                      true,
	"to":                        true,
	"cc":                        true,
	"bcc":                       true,
	"reply-to":                  true,
	"subject":                   true,
	"date":                      true,
	"message-id":                true,
	"mime-version":              true,
	"content-type":              true,
	"content-transfer-encoding": true,
}

// SMTPConfig configures the SMTP email sender. With zero Host and Port values,
// it targets localhost:1025 so it works out of the box with Mailpit.
type SMTPConfig struct {
	Host              string
	Port              int
	Username          string
	Password          string
	From              string
	UseTLS            bool
	RequireTLS        bool
	AllowInsecureAuth bool
	Timeout           time.Duration
	TLSConfig         *tls.Config
}

// SMTPSender delivers email messages over SMTP (including plaintext local
// Mailpit, STARTTLS submission servers, and implicit TLS).
type SMTPSender struct {
	cfg SMTPConfig
}

var _ Sender = (*SMTPSender)(nil)

// NewSMTPSender validates cfg and returns an SMTPSender.
func NewSMTPSender(cfg SMTPConfig) (*SMTPSender, error) {
	if strings.TrimSpace(cfg.Host) == "" {
		cfg.Host = defaultSMTPHost
	} else {
		host, err := sanitizeHeaderValue(cfg.Host)
		if err != nil {
			return nil, fmt.Errorf("email: invalid smtp host: %w", err)
		}

		cfg.Host = host
	}

	if cfg.Port == 0 {
		cfg.Port = defaultSMTPPort
	}
	if cfg.Port < 1 || cfg.Port > 65535 {
		return nil, fmt.Errorf("email: smtp port must be between 1 and 65535, got %d", cfg.Port)
	}

	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultSMTPTimeout
	}

	if strings.TrimSpace(cfg.From) != "" {
		from, err := validateSenderAddress("from", cfg.From)
		if err != nil {
			return nil, err
		}

		cfg.From = from
	}

	if cfg.Username != "" {
		if _, err := sanitizeHeaderValue(cfg.Username); err != nil {
			return nil, fmt.Errorf("email: invalid smtp username: %w", err)
		}
	}

	if cfg.TLSConfig != nil {
		cfg.TLSConfig = cfg.TLSConfig.Clone()
	}

	return &SMTPSender{cfg: cfg}, nil
}

// Send formats msg as RFC 5322 MIME and transmits it over SMTP.
func (s *SMTPSender) Send(ctx context.Context, msg Message) error {
	prepared, err := s.prepareMessage(msg)
	if err != nil {
		return err
	}

	raw, err := buildMIMEMessage(prepared)
	if err != nil {
		return err
	}

	conn, tlsActive, err := s.dial(ctx)
	if err != nil {
		return err
	}

	client, err := smtp.NewClient(conn, s.cfg.Host)
	if err != nil {
		_ = conn.Close()

		return fmt.Errorf("email: create smtp client: %w", err)
	}
	defer func() {
		_ = client.Close()
	}()

	if !tlsActive {
		if ok, _ := client.Extension("STARTTLS"); ok {
			tlsCfg := s.tlsConfig()
			if err := client.StartTLS(tlsCfg); err != nil {
				return fmt.Errorf("email: smtp starttls: %w", err)
			}

			tlsActive = true
		} else if s.cfg.RequireTLS {
			return errors.New("email: smtp server does not support STARTTLS")
		}
	}

	if s.cfg.Username != "" {
		if err := s.authenticate(client, tlsActive); err != nil {
			return err
		}
	}

	if err := client.Mail(prepared.envelopeFrom); err != nil {
		return fmt.Errorf("email: smtp MAIL FROM failed: %w", err)
	}

	for _, rcpt := range prepared.envelopeTo {
		if err := client.Rcpt(rcpt); err != nil {
			return fmt.Errorf("email: smtp RCPT TO failed: %w", err)
		}
	}

	wc, err := client.Data()
	if err != nil {
		return fmt.Errorf("email: smtp DATA command failed: %w", err)
	}

	if _, err := wc.Write(raw); err != nil {
		_ = wc.Close()

		return fmt.Errorf("email: write smtp message body: %w", err)
	}

	if err := wc.Close(); err != nil {
		return fmt.Errorf("email: finish smtp DATA command: %w", err)
	}

	if err := client.Quit(); err != nil {
		slog.WarnContext(ctx, "smtp QUIT failed after message acceptance",
			slog.String("smtp_host", s.cfg.Host),
			slog.Any("error", err),
		)
	}

	return nil
}

type preparedMessage struct {
	from         string
	envelopeFrom string
	to           []string
	envelopeTo   []string
	replyTo      string
	subject      string
	textBody     string
	htmlBody     string
	headers      map[string]string
}

func (s *SMTPSender) prepareMessage(msg Message) (preparedMessage, error) {
	fromRaw := msg.From
	if strings.TrimSpace(fromRaw) == "" {
		fromRaw = s.cfg.From
	}

	from, err := validateSenderAddress("from", fromRaw)
	if err != nil {
		return preparedMessage{}, err
	}

	envelopeFrom, err := parseEnvelopeAddress(from)
	if err != nil {
		return preparedMessage{}, err
	}

	to, envelopeTo, err := validateRecipients(msg.To)
	if err != nil {
		return preparedMessage{}, err
	}

	replyTo := ""
	if strings.TrimSpace(msg.ReplyTo) != "" {
		replyTo, err = validateSenderAddress("reply_to", msg.ReplyTo)
		if err != nil {
			return preparedMessage{}, err
		}
	}

	subject, err := sanitizeHeaderValue(msg.Subject)
	if err != nil {
		return preparedMessage{}, fmt.Errorf("email: invalid subject: %w", err)
	}

	if msg.TextBody == "" && msg.HTMLBody == "" {
		return preparedMessage{}, errors.New("email: message requires text or html body")
	}

	if err := validateCustomHeaders(msg.Headers, reservedSMTPHeaders); err != nil {
		return preparedMessage{}, err
	}

	return preparedMessage{
		from:         from,
		envelopeFrom: envelopeFrom,
		to:           to,
		envelopeTo:   envelopeTo,
		replyTo:      replyTo,
		subject:      subject,
		textBody:     msg.TextBody,
		htmlBody:     msg.HTMLBody,
		headers:      maps.Clone(msg.Headers),
	}, nil
}

func (s *SMTPSender) dial(ctx context.Context) (net.Conn, bool, error) {
	addr := net.JoinHostPort(s.cfg.Host, strconv.Itoa(s.cfg.Port))
	dialer := &net.Dialer{Timeout: s.cfg.Timeout}

	var (
		conn      net.Conn
		err       error
		tlsActive bool
	)
	if s.cfg.UseTLS {
		tlsDialer := &tls.Dialer{
			NetDialer: dialer,
			Config:    s.tlsConfig(),
		}
		conn, err = tlsDialer.DialContext(ctx, "tcp", addr)
		tlsActive = true
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return nil, false, fmt.Errorf("email: dial smtp server %s: %w", addr, err)
	}

	deadline := time.Now().Add(s.cfg.Timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)

	return conn, tlsActive, nil
}

func (s *SMTPSender) tlsConfig() *tls.Config {
	var cfg *tls.Config
	if s.cfg.TLSConfig != nil {
		cfg = s.cfg.TLSConfig.Clone()
	} else {
		cfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}

	if cfg.ServerName == "" {
		cfg.ServerName = s.cfg.Host
	}
	if cfg.MinVersion == 0 {
		cfg.MinVersion = tls.VersionTLS12
	}

	return cfg
}

func (s *SMTPSender) authenticate(client *smtp.Client, tlsActive bool) error {
	if !tlsActive && !isLoopbackHost(s.cfg.Host) {
		if !s.cfg.AllowInsecureAuth {
			return errors.New("email: refusing smtp auth without TLS unless AllowInsecureAuth is enabled")
		}

		return client.Auth(insecurePlainAuth{
			username: s.cfg.Username,
			password: s.cfg.Password,
		})
	}

	auth := smtp.PlainAuth("", s.cfg.Username, s.cfg.Password, s.cfg.Host)
	if err := client.Auth(auth); err != nil {
		return fmt.Errorf("email: smtp auth failed: %w", err)
	}

	return nil
}

type insecurePlainAuth struct {
	username string
	password string
}

func (a insecurePlainAuth) Start(_ *smtp.ServerInfo) (string, []byte, error) {
	resp := []byte("\x00" + a.username + "\x00" + a.password)

	return "PLAIN", resp, nil
}

func (a insecurePlainAuth) Next(_ []byte, more bool) ([]byte, error) {
	if more {
		return nil, errors.New("email: unexpected smtp auth challenge")
	}

	return nil, nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}

	ip := net.ParseIP(host)

	return ip != nil && ip.IsLoopback()
}

func buildMIMEMessage(msg preparedMessage) ([]byte, error) {
	msgID, err := generateMessageID(msg.envelopeFrom)
	if err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	writeHeader(&buf, "From", msg.from)
	writeHeader(&buf, "To", strings.Join(msg.to, ", "))
	if msg.replyTo != "" {
		writeHeader(&buf, "Reply-To", msg.replyTo)
	}
	writeHeader(&buf, "Subject", mime.QEncoding.Encode("utf-8", msg.subject))
	writeHeader(&buf, "Date", time.Now().UTC().Format(time.RFC1123Z))
	writeHeader(&buf, "Message-ID", msgID)
	writeHeader(&buf, "MIME-Version", "1.0")

	if len(msg.headers) > 0 {
		keys := slices.Sorted(maps.Keys(msg.headers))
		for _, k := range keys {
			writeHeader(&buf, k, msg.headers[k])
		}
	}

	switch {
	case msg.textBody != "" && msg.htmlBody != "":
		boundary, err := generateBoundary()
		if err != nil {
			return nil, err
		}

		writeHeader(&buf, "Content-Type", fmt.Sprintf("multipart/alternative; boundary=%q", boundary))
		buf.WriteString("\r\n")

		if err := writeMultipartPart(&buf, boundary, "text/plain; charset=UTF-8", msg.textBody); err != nil {
			return nil, err
		}
		if err := writeMultipartPart(&buf, boundary, "text/html; charset=UTF-8", msg.htmlBody); err != nil {
			return nil, err
		}

		fmt.Fprintf(&buf, "--%s--\r\n", boundary)

	case msg.htmlBody != "":
		writeHeader(&buf, "Content-Type", "text/html; charset=UTF-8")
		writeHeader(&buf, "Content-Transfer-Encoding", "quoted-printable")
		buf.WriteString("\r\n")
		if err := writeQuotedPrintable(&buf, msg.htmlBody); err != nil {
			return nil, err
		}

	default:
		writeHeader(&buf, "Content-Type", "text/plain; charset=UTF-8")
		writeHeader(&buf, "Content-Transfer-Encoding", "quoted-printable")
		buf.WriteString("\r\n")
		if err := writeQuotedPrintable(&buf, msg.textBody); err != nil {
			return nil, err
		}
	}

	return buf.Bytes(), nil
}

func writeHeader(w *bytes.Buffer, key, value string) {
	w.WriteString(key)
	w.WriteString(": ")
	w.WriteString(value)
	w.WriteString("\r\n")
}

func writeMultipartPart(w *bytes.Buffer, boundary, contentType, body string) error {
	fmt.Fprintf(w, "--%s\r\n", boundary)
	writeHeader(w, "Content-Type", contentType)
	writeHeader(w, "Content-Transfer-Encoding", "quoted-printable")
	w.WriteString("\r\n")

	if err := writeQuotedPrintable(w, body); err != nil {
		return err
	}

	w.WriteString("\r\n")

	return nil
}

func writeQuotedPrintable(w io.Writer, body string) error {
	qp := quotedprintable.NewWriter(w)
	if _, err := qp.Write([]byte(body)); err != nil {
		return fmt.Errorf("email: encode quoted-printable body: %w", err)
	}

	if err := qp.Close(); err != nil {
		return fmt.Errorf("email: finalize quoted-printable body: %w", err)
	}

	return nil
}

func generateMessageID(fromAddr string) (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("email: generate message id: %w", err)
	}

	domain := "agent-undo.local"
	if _, d, ok := strings.Cut(fromAddr, "@"); ok && d != "" {
		domain = d
	}

	return fmt.Sprintf("<%s.%d@%s>", hex.EncodeToString(b[:]), time.Now().UnixNano(), domain), nil
}

func generateBoundary() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("email: generate mime boundary: %w", err)
	}

	return "agentundo_" + hex.EncodeToString(b[:]), nil
}

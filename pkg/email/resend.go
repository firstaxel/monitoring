package email

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/firstaxel/monitoring/pkg/retry"
)

const (
	defaultResendBaseURL      = "https://api.resend.com"
	defaultResendHTTPTimeout  = 15 * time.Second
	defaultResendMaxAttempts  = 3
	defaultResendInitialDelay = 500 * time.Millisecond
	defaultResendMaxDelay     = 5 * time.Second
	maxResendResponseBytes    = 1 << 20
	resendProviderName        = "resend"
)

// ResendConfig configures the Resend HTTP email sender.
type ResendConfig struct {
	APIKey       string
	From         string
	BaseURL      string
	HTTPClient   *http.Client
	RetryOptions []retry.Option
}

// ResendSender delivers email messages through the Resend REST API, retrying
// only HTTP 429 and 5xx responses via pkg/retry.
type ResendSender struct {
	apiKey       string
	from         string
	endpoint     string
	client       *http.Client
	retryOptions []retry.Option
	now          func() time.Time
}

var _ Sender = (*ResendSender)(nil)

type resendEmailPayload struct {
	From    string            `json:"from"`
	To      []string          `json:"to"`
	Subject string            `json:"subject"`
	Text    string            `json:"text,omitempty"`
	HTML    string            `json:"html,omitempty"`
	ReplyTo string            `json:"reply_to,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
}

// NewResendSender validates cfg and returns a ResendSender.
func NewResendSender(cfg ResendConfig) (*ResendSender, error) {
	apiKey := strings.TrimSpace(cfg.APIKey)
	if apiKey == "" {
		return nil, errors.New("email: resend api key is required")
	}

	from := ""
	if strings.TrimSpace(cfg.From) != "" {
		parsedFrom, err := validateSenderAddress("from", cfg.From)
		if err != nil {
			return nil, err
		}

		from = parsedFrom
	}

	baseURL := strings.TrimSpace(cfg.BaseURL)
	if baseURL == "" {
		baseURL = defaultResendBaseURL
	}

	parsedURL, err := url.Parse(baseURL)
	if err != nil || parsedURL.Host == "" {
		return nil, errors.New("email: invalid resend base url")
	}

	scheme := strings.ToLower(parsedURL.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("email: unsupported resend url scheme %q", parsedURL.Scheme)
	}

	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultResendHTTPTimeout}
	}

	retryOpts := []retry.Option{
		retry.WithMaxAttempts(defaultResendMaxAttempts),
		retry.WithInitialDelay(defaultResendInitialDelay),
		retry.WithMaxDelay(defaultResendMaxDelay),
	}
	retryOpts = append(retryOpts, cfg.RetryOptions...)

	return &ResendSender{
		apiKey:       apiKey,
		from:         from,
		endpoint:     strings.TrimRight(baseURL, "/") + "/emails",
		client:       client,
		retryOptions: retryOpts,
		now:          time.Now,
	}, nil
}

// Send submits msg to the Resend /emails API. Only HTTP 429 and 5xx responses
// are retried; permanent 4xx errors and other failures return immediately.
func (s *ResendSender) Send(ctx context.Context, msg Message) error {
	fromRaw := msg.From
	if strings.TrimSpace(fromRaw) == "" {
		fromRaw = s.from
	}

	from, err := validateSenderAddress("from", fromRaw)
	if err != nil {
		return err
	}

	to, _, err := validateRecipients(msg.To)
	if err != nil {
		return err
	}

	replyTo := ""
	if strings.TrimSpace(msg.ReplyTo) != "" {
		replyTo, err = validateSenderAddress("reply_to", msg.ReplyTo)
		if err != nil {
			return err
		}
	}

	subject, err := sanitizeHeaderValue(msg.Subject)
	if err != nil {
		return fmt.Errorf("email: invalid subject: %w", err)
	}

	if msg.TextBody == "" && msg.HTMLBody == "" {
		return errors.New("email: message requires text or html body")
	}

	if err := validateCustomHeaders(msg.Headers, map[string]bool{}); err != nil {
		return err
	}

	var (
		idempotencyKey string
		bodyHeaders    map[string]string
	)
	for k, v := range msg.Headers {
		if strings.EqualFold(k, "Idempotency-Key") {
			idempotencyKey = strings.TrimSpace(v)
			continue
		}

		if bodyHeaders == nil {
			bodyHeaders = make(map[string]string, len(msg.Headers))
		}
		bodyHeaders[k] = v
	}

	payload, err := json.Marshal(resendEmailPayload{
		From:    from,
		To:      to,
		Subject: subject,
		Text:    msg.TextBody,
		HTML:    msg.HTMLBody,
		ReplyTo: replyTo,
		Headers: bodyHeaders,
	})
	if err != nil {
		return fmt.Errorf("email: marshal resend payload: %w", err)
	}

	opts := make([]retry.Option, 0, len(s.retryOptions)+1)
	opts = append(opts, s.retryOptions...)
	opts = append(opts, retry.WithRetryIf(isRetryableResendError))

	return retry.Do(ctx, func(attemptCtx context.Context) error {
		return s.sendOnce(attemptCtx, payload, idempotencyKey)
	}, opts...)
}

func (s *ResendSender) sendOnce(ctx context.Context, payload []byte, idempotencyKey string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpoint, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("email: create resend request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+s.apiKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("email: send resend request: %w", err)
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxResendResponseBytes))
	if resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices {
		return nil
	}

	httpErr := &HTTPError{
		Provider:   resendProviderName,
		StatusCode: resp.StatusCode,
		Body:       truncateBytes(body, maxErrorBodyBytes),
	}

	if retryAfter, ok := parseRetryAfter(resp.Header.Get("Retry-After"), s.now()); ok {
		httpErr.RetryAfter = retryAfter

		return retry.After(httpErr, retryAfter)
	}

	return httpErr
}

func isRetryableResendError(err error) bool {
	httpErr, ok := errors.AsType[*HTTPError](err)

	return ok && httpErr.IsRetryable()
}

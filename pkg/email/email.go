// Package email defines the email sending interface, provider implementations
// (SMTP and Resend), and embedded HTML/text notification templates.
package email

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"time"
)

const (
	maxErrorBodyBytes = 512
	defaultSMTPPort   = 1025
)

// Sender delivers an email message to one or more recipients.
type Sender interface {
	Send(ctx context.Context, msg Message) error
}

// Message describes an outbound email message.
type Message struct {
	From     string
	To       []string
	ReplyTo  string
	Subject  string
	TextBody string
	HTMLBody string
	Headers  map[string]string
}

// HTTPError represents a non-2xx response returned by an HTTP email provider.
type HTTPError struct {
	Provider   string
	StatusCode int
	Body       string
	RetryAfter time.Duration
}

// Error returns a concise summary without exposing credentials.
func (e *HTTPError) Error() string {
	if e.Body == "" {
		return fmt.Sprintf("email: %s returned status %d", e.Provider, e.StatusCode)
	}

	return fmt.Sprintf("email: %s returned status %d: %s", e.Provider, e.StatusCode, e.Body)
}

// IsRetryable reports whether the HTTP status code is retryable (429 or 5xx).
func (e *HTTPError) IsRetryable() bool {
	return e.StatusCode == http.StatusTooManyRequests || e.StatusCode >= http.StatusInternalServerError
}

func validateSenderAddress(field, raw string) (string, error) {
	trimmed, err := sanitizeHeaderValue(raw)
	if err != nil {
		return "", fmt.Errorf("email: invalid %s: %w", field, err)
	}

	if trimmed == "" {
		return "", fmt.Errorf("email: %s is required", field)
	}

	addr, err := mail.ParseAddress(trimmed)
	if err != nil {
		return "", fmt.Errorf("email: invalid %s address: %w", field, err)
	}

	return addr.String(), nil
}

func parseEnvelopeAddress(raw string) (string, error) {
	addr, err := mail.ParseAddress(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("email: invalid address: %w", err)
	}

	return addr.Address, nil
}

func validateRecipients(addrs []string) (formatted, envelope []string, err error) {
	if len(addrs) == 0 {
		return nil, nil, errors.New("email: at least one recipient is required")
	}

	formatted = make([]string, 0, len(addrs))
	envelope = make([]string, 0, len(addrs))
	for _, raw := range addrs {
		sanitized, sanitizeErr := sanitizeHeaderValue(raw)
		if sanitizeErr != nil {
			return nil, nil, fmt.Errorf("email: invalid recipient: %w", sanitizeErr)
		}

		if sanitized == "" {
			return nil, nil, errors.New("email: recipient address must not be empty")
		}

		addr, parseErr := mail.ParseAddress(sanitized)
		if parseErr != nil {
			return nil, nil, fmt.Errorf("email: invalid recipient address: %w", parseErr)
		}

		formatted = append(formatted, addr.String())
		envelope = append(envelope, addr.Address)
	}

	return formatted, envelope, nil
}

func sanitizeHeaderValue(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if strings.ContainsAny(trimmed, "\r\n\x00") {
		return "", errors.New("header value must not contain control characters")
	}

	return trimmed, nil
}

func validateCustomHeaders(headers map[string]string, reserved map[string]bool) error {
	for k, v := range headers {
		key, err := sanitizeHeaderValue(k)
		if err != nil || key == "" {
			return errors.New("email: invalid custom header name")
		}

		if strings.Contains(key, ":") || strings.ContainsAny(key, " \t") {
			return fmt.Errorf("email: invalid custom header name %q", key)
		}

		if reserved[strings.ToLower(key)] {
			return fmt.Errorf("email: header %q is reserved", key)
		}

		if _, err := sanitizeHeaderValue(v); err != nil {
			return fmt.Errorf("email: invalid value for header %q: %w", key, err)
		}
	}

	return nil
}

const maxRetryAfterSecs = int64(math.MaxInt64 / time.Second)

func parseRetryAfter(raw string, now time.Time) (time.Duration, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, false
	}

	if secs, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
		if secs <= 0 {
			return 0, true
		}
		if secs > maxRetryAfterSecs {
			return time.Duration(math.MaxInt64), true
		}

		return time.Duration(secs) * time.Second, true
	}

	if when, err := http.ParseTime(trimmed); err == nil {
		return max(when.Sub(now), 0), true
	}

	return 0, false
}

func truncateBytes(raw []byte, maxBytes int) string {
	trimmed := strings.TrimSpace(string(raw))
	if len(trimmed) <= maxBytes {
		return trimmed
	}

	return trimmed[:maxBytes] + "..."
}

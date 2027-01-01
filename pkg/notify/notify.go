// Package notify dispatches alert notifications to Slack, Discord, PagerDuty,
// and HMAC-SHA256 signed webhooks over SSRF-protected HTTP clients.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/firstaxel/monitoring/pkg/netutil"
	"github.com/firstaxel/monitoring/pkg/retry"
)

// Notification severity levels used to format chat and incident payloads.
const (
	SeverityInfo     = "info"
	SeverityWarning  = "warning"
	SeverityError    = "error"
	SeverityCritical = "critical"
)

// Signed webhook HTTP headers attached by SendSignedWebhook.
const (
	HeaderTimestamp = "X-AgentUndo-Timestamp"
	HeaderEvent     = "X-AgentUndo-Event"
	HeaderSignature = "X-AgentUndo-Signature"
)

const (
	defaultMaxAttempts   = 3
	defaultInitialDelay  = 500 * time.Millisecond
	defaultMaxDelay      = 5 * time.Second
	maxResponseBodyBytes = 1 << 20
	maxErrorBodyBytes    = 512
)

var errPermanent = errors.New("notify: permanent delivery error")

// Notification describes a structured alert delivered by a Dispatcher.
type Notification struct {
	EventID    string         `json:"event_id"`
	EventType  string         `json:"event_type"`
	OrgID      string         `json:"org_id"`
	Title      string         `json:"title"`
	Summary    string         `json:"summary"`
	Severity   string         `json:"severity"`
	ToolName   string         `json:"tool_name,omitempty"`
	RunID      string         `json:"run_id,omitempty"`
	ActionID   string         `json:"action_id,omitempty"`
	OccurredAt time.Time      `json:"occurred_at"`
	Details    map[string]any `json:"details,omitempty"`
}

// SlackConfig configures delivery to a Slack incoming webhook URL.
type SlackConfig struct {
	WebhookURL string
}

// DiscordConfig configures delivery to a Discord incoming webhook URL.
type DiscordConfig struct {
	WebhookURL string
}

// PagerDutyConfig configures delivery to the PagerDuty Events API v2.
type PagerDutyConfig struct {
	RoutingKey string
	EventsURL  string
	Source     string
}

// WebhookConfig configures delivery to a custom signed webhook endpoint.
type WebhookConfig struct {
	URL     string
	Secret  string
	Headers map[string]string
}

// Dispatcher sends structured notifications to external chat, incident, and
// webhook integrations.
type Dispatcher interface {
	SendSlack(ctx context.Context, cfg SlackConfig, msg Notification) error
	SendDiscord(ctx context.Context, cfg DiscordConfig, msg Notification) error
	SendPagerDuty(ctx context.Context, cfg PagerDutyConfig, msg Notification) error
	SendSignedWebhook(ctx context.Context, cfg WebhookConfig, msg Notification) error
}

// HTTPError represents a non-2xx HTTP response from a downstream target.
// Target URLs and secrets are never included in its fields or Error string.
type HTTPError struct {
	Provider   string
	StatusCode int
	Body       string
	RetryAfter time.Duration
}

// Error returns a concise description safe for logs and delivery records.
func (e *HTTPError) Error() string {
	if e.Body == "" {
		return fmt.Sprintf("notify: %s returned status %d", e.Provider, e.StatusCode)
	}

	return fmt.Sprintf("notify: %s returned status %d: %s", e.Provider, e.StatusCode, e.Body)
}

// IsRetryable reports whether the status code represents a transient failure
// (429 Too Many Requests or 5xx server error).
func (e *HTTPError) IsRetryable() bool {
	return e.StatusCode == http.StatusTooManyRequests || e.StatusCode >= http.StatusInternalServerError
}

// Option configures an HTTPDispatcher.
type Option func(*dispatcherConfig)

type dispatcherConfig struct {
	allowPrivate bool
	httpClient   *http.Client
	retryOptions []retry.Option
	now          func() time.Time
}

// WithAllowPrivate permits delivery to private and loopback addresses when
// using the default SSRF-protected HTTP client (intended for local dev).
func WithAllowPrivate(allow bool) Option {
	return func(c *dispatcherConfig) {
		c.allowPrivate = allow
	}
}

// WithHTTPClient overrides the HTTP client used for outbound deliveries.
func WithHTTPClient(client *http.Client) Option {
	return func(c *dispatcherConfig) {
		if client != nil {
			c.httpClient = client
		}
	}
}

// WithRetryOptions appends retry configuration options for outbound delivery.
func WithRetryOptions(opts ...retry.Option) Option {
	return func(c *dispatcherConfig) {
		c.retryOptions = append(c.retryOptions, opts...)
	}
}

// WithClock overrides the clock used for timestamps and webhook signatures.
func WithClock(now func() time.Time) Option {
	return func(c *dispatcherConfig) {
		if now != nil {
			c.now = now
		}
	}
}

// HTTPDispatcher implements Dispatcher using an SSRF-protected HTTP client and
// bounded exponential-backoff retries via pkg/retry.
type HTTPDispatcher struct {
	client       *http.Client
	retryOptions []retry.Option
	now          func() time.Time
}

var _ Dispatcher = (*HTTPDispatcher)(nil)

// NewDispatcher creates an HTTPDispatcher protected against SSRF by default.
func NewDispatcher(opts ...Option) *HTTPDispatcher {
	cfg := dispatcherConfig{
		allowPrivate: false,
		retryOptions: []retry.Option{
			retry.WithMaxAttempts(defaultMaxAttempts),
			retry.WithInitialDelay(defaultInitialDelay),
			retry.WithMaxDelay(defaultMaxDelay),
		},
		now: time.Now,
	}

	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	client := cfg.httpClient
	if client == nil {
		client = netutil.NewSSRFProtectedHTTPClient(cfg.allowPrivate)
	}

	return &HTTPDispatcher{
		client:       client,
		retryOptions: cfg.retryOptions,
		now:          cfg.now,
	}
}

func (d *HTTPDispatcher) normalizeNotification(msg Notification) Notification {
	if msg.OccurredAt.IsZero() {
		msg.OccurredAt = d.now().UTC()
	} else {
		msg.OccurredAt = msg.OccurredAt.UTC()
	}

	if strings.TrimSpace(msg.Severity) == "" {
		msg.Severity = SeverityInfo
	} else {
		msg.Severity = strings.ToLower(strings.TrimSpace(msg.Severity))
	}

	if strings.TrimSpace(msg.Title) == "" {
		if strings.TrimSpace(msg.EventType) != "" {
			msg.Title = msg.EventType
		} else {
			msg.Title = "Agent-Undo alert"
		}
	}

	return msg
}

func (d *HTTPDispatcher) postJSON(
	ctx context.Context,
	provider string,
	rawURL string,
	payload any,
	headers map[string]string,
) error {
	targetURL, err := ValidateTargetURL(rawURL)
	if err != nil {
		return fmt.Errorf("%w: %w", errPermanent, err)
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("%w: notify: marshal %s payload: %w", errPermanent, provider, err)
	}

	return d.postBytes(ctx, provider, targetURL, body, headers)
}

func (d *HTTPDispatcher) postBytes(
	ctx context.Context,
	provider string,
	targetURL string,
	body []byte,
	headers map[string]string,
) error {
	redacted := RedactURL(targetURL)

	opts := make([]retry.Option, 0, len(d.retryOptions)+1)
	opts = append(opts, d.retryOptions...)
	opts = append(opts, retry.WithRetryIf(isRetryableError))

	return retry.Do(ctx, func(attemptCtx context.Context) error {
		req, err := http.NewRequestWithContext(attemptCtx, http.MethodPost, targetURL, bytes.NewReader(body))
		if err != nil {
			return fmt.Errorf("%w: notify: build %s request for %s: %w", errPermanent, provider, redacted, err)
		}

		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		for k, v := range headers {
			req.Header.Set(k, v)
		}

		resp, err := d.client.Do(req)
		if err != nil {
			return sanitizeTransportError(provider, redacted, err)
		}
		defer func() {
			_ = resp.Body.Close()
		}()

		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
		if resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices {
			return nil
		}

		httpErr := &HTTPError{
			Provider:   provider,
			StatusCode: resp.StatusCode,
			Body:       truncateBytes(respBody, maxErrorBodyBytes),
		}

		if retryAfter, ok := parseRetryAfter(resp.Header.Get("Retry-After"), d.now()); ok {
			httpErr.RetryAfter = retryAfter

			return retry.After(httpErr, retryAfter)
		}

		return httpErr
	}, opts...)
}

// ValidateTargetURL checks that rawURL uses http or https and specifies a host.
func ValidateTargetURL(rawURL string) (string, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return "", errors.New("notify: target url is required")
	}

	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" {
		return "", errors.New("notify: invalid target url")
	}

	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("notify: unsupported url scheme %q", parsed.Scheme)
	}

	return trimmed, nil
}

// RedactURL strips path tokens, query strings, fragments, and userinfo so
// webhook URLs can be safely referenced in logs and error messages.
func RedactURL(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Host == "" {
		return "[invalid-url]"
	}

	if parsed.Path != "" && parsed.Path != "/" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return parsed.Scheme + "://" + parsed.Host + "/[redacted]"
	}

	return parsed.Scheme + "://" + parsed.Host
}

func sanitizeTransportError(provider, redactedURL string, err error) error {
	// Strip *url.Error wrappers so secret webhook URL paths never escape.
	if urlErr, ok := errors.AsType[*url.Error](err); ok && urlErr.Err != nil {
		return fmt.Errorf("notify: %s request to %s failed: %w", provider, redactedURL, urlErr.Err)
	}

	return fmt.Errorf("notify: %s request to %s failed: %w", provider, redactedURL, err)
}

func isRetryableError(err error) bool {
	if err == nil {
		return false
	}

	if errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, netutil.ErrBlockedAddress) ||
		errors.Is(err, errPermanent) {
		return false
	}

	if httpErr, ok := errors.AsType[*HTTPError](err); ok {
		return httpErr.IsRetryable()
	}

	if netErr, ok := errors.AsType[net.Error](err); ok && netErr.Timeout() {
		return true
	}

	return errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF)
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

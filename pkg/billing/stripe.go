// Package billing implements the pluggable Stripe REST client, webhook
// signature verification, and quota enforcement contracts.
package billing

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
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
	"time"

	"github.com/firstaxel/monitoring/pkg/retry"
)

const (
	// DefaultStripeBaseURL is the production Stripe REST API base URL.
	DefaultStripeBaseURL = "https://api.stripe.com"
	// DefaultStripeHTTPTimeout is the default timeout for Stripe API requests.
	DefaultStripeHTTPTimeout = 15 * time.Second
	// DefaultStripeMaxAttempts is the default attempt count including the first try.
	DefaultStripeMaxAttempts = 3
	// DefaultStripeInitialDelay is the base exponential backoff delay.
	DefaultStripeInitialDelay = 500 * time.Millisecond
	// DefaultStripeMaxDelay caps exponential backoff and Retry-After delays.
	DefaultStripeMaxDelay = 5 * time.Second
	// DefaultWebhookTolerance is the allowed timestamp skew for Stripe webhooks.
	DefaultWebhookTolerance = 5 * time.Minute

	maxStripeResponseBytes  = 1 << 20
	maxStripeErrorBodyBytes = 512
	maxRetryAfterSecs       = int64(math.MaxInt64 / time.Second)
)

var (
	// ErrInvalidSignature indicates the Stripe-Signature header is missing,
	// malformed, or does not match the payload HMAC.
	ErrInvalidSignature = errors.New("billing: invalid stripe signature")
	// ErrSignatureExpired indicates the Stripe-Signature timestamp falls
	// outside the configured replay tolerance window.
	ErrSignatureExpired = errors.New("billing: stripe signature timestamp outside tolerance")
)

// StripeHTTPError represents a non-2xx HTTP response returned by Stripe.
// Secret keys and authorization headers are never stored on this error.
type StripeHTTPError struct {
	StatusCode int
	Type       string
	Code       string
	Message    string
	RetryAfter time.Duration
}

// Error returns a concise description of the Stripe HTTP error.
func (e *StripeHTTPError) Error() string {
	switch {
	case e.Code != "" && e.Message != "":
		return fmt.Sprintf("billing: stripe http %d (%s): %s", e.StatusCode, e.Code, e.Message)
	case e.Message != "":
		return fmt.Sprintf("billing: stripe http %d: %s", e.StatusCode, e.Message)
	default:
		return fmt.Sprintf("billing: stripe http %d", e.StatusCode)
	}
}

// IsRetryable reports whether the status code represents a transient Stripe
// failure (HTTP 429 or 5xx). Permanent 4xx errors return false.
func (e *StripeHTTPError) IsRetryable() bool {
	return e.StatusCode == http.StatusTooManyRequests || e.StatusCode >= http.StatusInternalServerError
}

// StripeConfig configures a StripeClient.
type StripeConfig struct {
	SecretKey    string
	BaseURL      string
	HTTPClient   *http.Client
	RetryOptions []retry.Option
	Clock        func() time.Time
}

// CheckoutSessionRequest carries inputs for creating a Stripe Checkout Session.
type CheckoutSessionRequest struct {
	OrgID          string
	PlanID         string
	PriceID        string
	CustomerID     string
	CustomerEmail  string
	SuccessURL     string
	CancelURL      string
	IdempotencyKey string
}

// CheckoutSession holds the created Stripe Checkout Session identifiers.
type CheckoutSession struct {
	ID  string `json:"id"`
	URL string `json:"url"`
}

// PortalSessionRequest carries inputs for creating a Stripe Billing Portal session.
type PortalSessionRequest struct {
	CustomerID     string
	ReturnURL      string
	IdempotencyKey string
}

// PortalSession holds the created Stripe Billing Portal session identifiers.
type PortalSession struct {
	ID  string `json:"id"`
	URL string `json:"url"`
}

// MeterEventRequest carries inputs for reporting a Stripe Billing Meter Event.
type MeterEventRequest struct {
	EventName        string
	StripeCustomerID string
	Value            int64
	Timestamp        time.Time
	IdempotencyKey   string
}

// StripeClient calls a minimal subset of Stripe's REST API using net/http and
// pkg/retry without pulling in the full Stripe SDK.
type StripeClient struct {
	secretKey    string
	baseURL      string
	client       *http.Client
	retryOptions []retry.Option
	now          func() time.Time
}

// NewStripeClient validates cfg and returns a configured StripeClient.
func NewStripeClient(cfg StripeConfig) (*StripeClient, error) {
	secretKey := strings.TrimSpace(cfg.SecretKey)
	if secretKey == "" {
		return nil, errors.New("billing: stripe secret key is required")
	}

	baseURL := strings.TrimSpace(cfg.BaseURL)
	if baseURL == "" {
		baseURL = DefaultStripeBaseURL
	}

	parsedURL, err := url.Parse(baseURL)
	if err != nil || parsedURL.Host == "" {
		return nil, errors.New("billing: invalid stripe base url")
	}

	scheme := strings.ToLower(parsedURL.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("billing: unsupported stripe url scheme %q", parsedURL.Scheme)
	}

	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: DefaultStripeHTTPTimeout}
	}

	nowFn := cfg.Clock
	if nowFn == nil {
		nowFn = time.Now
	}

	retryOpts := []retry.Option{
		retry.WithMaxAttempts(DefaultStripeMaxAttempts),
		retry.WithInitialDelay(DefaultStripeInitialDelay),
		retry.WithMaxDelay(DefaultStripeMaxDelay),
	}
	retryOpts = append(retryOpts, cfg.RetryOptions...)

	return &StripeClient{
		secretKey:    secretKey,
		baseURL:      strings.TrimRight(baseURL, "/"),
		client:       client,
		retryOptions: retryOpts,
		now:          nowFn,
	}, nil
}

// CreateCheckoutSession creates a subscription Checkout Session via
// POST /v1/checkout/sessions.
func (c *StripeClient) CreateCheckoutSession(ctx context.Context, req CheckoutSessionRequest) (CheckoutSession, error) {
	if strings.TrimSpace(req.PriceID) == "" {
		return CheckoutSession{}, errors.New("billing: price id is required")
	}
	if strings.TrimSpace(req.SuccessURL) == "" || strings.TrimSpace(req.CancelURL) == "" {
		return CheckoutSession{}, errors.New("billing: success and cancel urls are required")
	}

	form := url.Values{}
	form.Set("mode", "subscription")
	form.Set("success_url", strings.TrimSpace(req.SuccessURL))
	form.Set("cancel_url", strings.TrimSpace(req.CancelURL))
	form.Set("line_items[0][price]", strings.TrimSpace(req.PriceID))
	form.Set("line_items[0][quantity]", "1")

	if orgID := strings.TrimSpace(req.OrgID); orgID != "" {
		form.Set("client_reference_id", orgID)
		form.Set("metadata[org_id]", orgID)
		form.Set("subscription_data[metadata][org_id]", orgID)
	}
	if planID := strings.TrimSpace(req.PlanID); planID != "" {
		form.Set("metadata[plan_id]", planID)
		form.Set("subscription_data[metadata][plan_id]", planID)
	}
	if customerID := strings.TrimSpace(req.CustomerID); customerID != "" {
		form.Set("customer", customerID)
	} else if email := strings.TrimSpace(req.CustomerEmail); email != "" {
		form.Set("customer_email", email)
	}

	body, err := c.postForm(ctx, "/v1/checkout/sessions", form, req.IdempotencyKey)
	if err != nil {
		return CheckoutSession{}, err
	}

	var session CheckoutSession
	if err := json.Unmarshal(body, &session); err != nil {
		return CheckoutSession{}, fmt.Errorf("billing: decode checkout session response: %w", err)
	}

	return session, nil
}

// CreateBillingPortalSession creates a self-serve customer portal session via
// POST /v1/billing_portal/sessions.
func (c *StripeClient) CreateBillingPortalSession(ctx context.Context, req PortalSessionRequest) (PortalSession, error) {
	customerID := strings.TrimSpace(req.CustomerID)
	if customerID == "" {
		return PortalSession{}, errors.New("billing: stripe customer id is required")
	}
	returnURL := strings.TrimSpace(req.ReturnURL)
	if returnURL == "" {
		return PortalSession{}, errors.New("billing: return url is required")
	}

	form := url.Values{}
	form.Set("customer", customerID)
	form.Set("return_url", returnURL)

	body, err := c.postForm(ctx, "/v1/billing_portal/sessions", form, req.IdempotencyKey)
	if err != nil {
		return PortalSession{}, err
	}

	var session PortalSession
	if err := json.Unmarshal(body, &session); err != nil {
		return PortalSession{}, fmt.Errorf("billing: decode billing portal session response: %w", err)
	}

	return session, nil
}

// CreateMeterEvent reports a metered usage event via POST /v1/billing/meter_events
// with Idempotency-Key set to req.IdempotencyKey when supplied.
func (c *StripeClient) CreateMeterEvent(ctx context.Context, req MeterEventRequest) error {
	eventName := strings.TrimSpace(req.EventName)
	if eventName == "" {
		return errors.New("billing: meter event name is required")
	}
	customerID := strings.TrimSpace(req.StripeCustomerID)
	if customerID == "" {
		return errors.New("billing: stripe customer id is required")
	}
	if req.Value < 0 {
		return errors.New("billing: meter event value must not be negative")
	}

	form := url.Values{}
	form.Set("event_name", eventName)
	form.Set("payload[stripe_customer_id]", customerID)
	form.Set("payload[value]", strconv.FormatInt(req.Value, 10))
	if !req.Timestamp.IsZero() {
		form.Set("timestamp", strconv.FormatInt(req.Timestamp.UTC().Unix(), 10))
	}
	if idempotencyKey := strings.TrimSpace(req.IdempotencyKey); idempotencyKey != "" {
		form.Set("identifier", idempotencyKey)
	}

	_, err := c.postForm(ctx, "/v1/billing/meter_events", form, req.IdempotencyKey)

	return err
}

func (c *StripeClient) postForm(ctx context.Context, path string, form url.Values, idempotencyKey string) ([]byte, error) {
	encoded := form.Encode()
	endpoint := c.baseURL + path
	key := strings.TrimSpace(idempotencyKey)

	opts := make([]retry.Option, 0, len(c.retryOptions)+1)
	opts = append(opts, c.retryOptions...)
	opts = append(opts, retry.WithRetryIf(func(err error) bool {
		return isRetryableStripeError(err, key != "")
	}))

	return retry.DoValue(ctx, func(attemptCtx context.Context) ([]byte, error) {
		return c.postFormOnce(attemptCtx, endpoint, encoded, key)
	}, opts...)
}

func (c *StripeClient) postFormOnce(ctx context.Context, endpoint, encodedForm, idempotencyKey string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(encodedForm))
	if err != nil {
		return nil, fmt.Errorf("billing: create stripe request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+c.secretKey)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("billing: send stripe request: %w", err)
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxStripeResponseBytes+1))
	if readErr != nil {
		return nil, fmt.Errorf("billing: read stripe response: %w", readErr)
	}
	if len(body) > maxStripeResponseBytes {
		return nil, errors.New("billing: stripe response body exceeded size limit")
	}

	if resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices {
		return body, nil
	}

	httpErr := parseStripeError(resp.StatusCode, body)
	if retryAfter, ok := parseRetryAfter(resp.Header.Get("Retry-After"), c.now()); ok {
		httpErr.RetryAfter = retryAfter

		return nil, retry.After(httpErr, retryAfter)
	}

	return nil, httpErr
}

type stripeErrorEnvelope struct {
	Error struct {
		Type    string `json:"type"`
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func parseStripeError(statusCode int, body []byte) *StripeHTTPError {
	var env stripeErrorEnvelope
	if err := json.Unmarshal(body, &env); err == nil && (env.Error.Message != "" || env.Error.Code != "" || env.Error.Type != "") {
		return &StripeHTTPError{
			StatusCode: statusCode,
			Type:       env.Error.Type,
			Code:       env.Error.Code,
			Message:    truncateString(env.Error.Message, maxStripeErrorBodyBytes),
		}
	}

	return &StripeHTTPError{
		StatusCode: statusCode,
		Message:    truncateString(string(body), maxStripeErrorBodyBytes),
	}
}

func isRetryableStripeError(err error, hasIdempotencyKey bool) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}

	if httpErr, ok := errors.AsType[*StripeHTTPError](err); ok {
		return httpErr.IsRetryable()
	}

	if hasIdempotencyKey {
		if netErr, ok := errors.AsType[net.Error](err); ok {
			return netErr.Timeout()
		}
	}

	return false
}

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

func truncateString(raw string, maxBytes int) string {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) <= maxBytes {
		return trimmed
	}

	return trimmed[:maxBytes] + "..."
}

// VerifyStripeSignature validates a Stripe-Signature header against the exact
// raw webhook payload bytes using HMAC-SHA256 and a replay tolerance window.
// Multiple v1 signatures are accepted during signing-secret rotation as long
// as at least one matches in constant time.
func VerifyStripeSignature(payload []byte, header, secret string, now time.Time, tolerance time.Duration) error {
	if strings.TrimSpace(secret) == "" {
		return ErrInvalidSignature
	}
	if strings.TrimSpace(header) == "" {
		return ErrInvalidSignature
	}
	if tolerance <= 0 {
		tolerance = DefaultWebhookTolerance
	}
	if now.IsZero() {
		now = time.Now()
	}

	var (
		timestampStr string
		signatures   []string
	)

	for part := range strings.SplitSeq(header, ",") {
		key, val, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)

		switch key {
		case "t":
			if timestampStr != "" && timestampStr != val {
				return ErrInvalidSignature
			}
			timestampStr = val
		case "v1":
			if val != "" {
				signatures = append(signatures, val)
			}
		}
	}

	if timestampStr == "" || len(signatures) == 0 {
		return ErrInvalidSignature
	}

	tsSec, err := strconv.ParseInt(timestampStr, 10, 64)
	if err != nil || tsSec < 0 {
		return ErrInvalidSignature
	}

	// time.Sub saturates at math.MinInt64/math.MaxInt64, avoiding negation overflow.
	diff := now.Sub(time.Unix(tsSec, 0))
	if diff > tolerance || diff < -tolerance {
		return ErrSignatureExpired
	}

	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestampStr))
	mac.Write([]byte("."))
	mac.Write(payload)
	expected := mac.Sum(nil)

	for _, sigHex := range signatures {
		sig, err := hex.DecodeString(sigHex)
		if err != nil {
			continue
		}
		if hmac.Equal(sig, expected) {
			return nil
		}
	}

	return ErrInvalidSignature
}

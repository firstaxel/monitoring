package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strconv"
	"strings"
)

const webhookProviderName = "webhook"

var reservedWebhookHeaders = map[string]bool{
	"host":                           true,
	"content-type":                   true,
	"content-length":                 true,
	"accept":                         true,
	strings.ToLower(HeaderTimestamp): true,
	strings.ToLower(HeaderEvent):     true,
	strings.ToLower(HeaderSignature): true,
}

// SignWebhook computes the X-AgentUndo-Signature header value for a webhook
// request body and Unix-seconds timestamp string using HMAC-SHA256.
func SignWebhook(secret, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(body)

	return "v1=" + hex.EncodeToString(mac.Sum(nil))
}

// SendSignedWebhook delivers msg as JSON signed with X-AgentUndo-Timestamp,
// X-AgentUndo-Event, and X-AgentUndo-Signature: v1=<hmac-sha256>.
func (d *HTTPDispatcher) SendSignedWebhook(ctx context.Context, cfg WebhookConfig, msg Notification) error {
	targetURL, err := ValidateTargetURL(cfg.URL)
	if err != nil {
		return fmt.Errorf("%w: %w", errPermanent, err)
	}

	if cfg.Secret == "" {
		return fmt.Errorf("%w: notify: webhook signing secret is required", errPermanent)
	}

	headers, err := ValidateWebhookHeaders(cfg.Headers)
	if err != nil {
		return fmt.Errorf("%w: %w", errPermanent, err)
	}

	normalized := d.normalizeNotification(msg)
	body, err := json.Marshal(normalized)
	if err != nil {
		return fmt.Errorf("%w: notify: marshal webhook payload: %w", errPermanent, err)
	}

	timestamp := strconv.FormatInt(d.now().Unix(), 10)
	headers[HeaderTimestamp] = timestamp
	headers[HeaderEvent] = normalized.EventType
	headers[HeaderSignature] = SignWebhook(cfg.Secret, timestamp, body)

	return d.postBytes(ctx, webhookProviderName, targetURL, body, headers)
}

// ValidateWebhookHeaders validates custom webhook header names and values and
// rejects headers that attempt to override signing or framing headers.
func ValidateWebhookHeaders(raw map[string]string) (map[string]string, error) {
	out := make(map[string]string, len(raw)+3)
	for k, v := range raw {
		key := strings.TrimSpace(k)
		if key == "" || strings.ContainsAny(key, ":\r\n\x00 \t") {
			return nil, errors.New("notify: invalid webhook header name")
		}

		if reservedWebhookHeaders[strings.ToLower(key)] {
			return nil, fmt.Errorf("notify: webhook header %q is reserved", key)
		}

		if strings.ContainsAny(v, "\r\n\x00") {
			return nil, fmt.Errorf("notify: invalid value for webhook header %q", key)
		}

		out[key] = strings.TrimSpace(v)
	}

	return maps.Clone(out), nil
}

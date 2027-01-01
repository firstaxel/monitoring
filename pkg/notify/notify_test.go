package notify

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/firstaxel/monitoring/pkg/netutil"
	"github.com/firstaxel/monitoring/pkg/retry"
)

func TestSendSignedWebhookAndHeaders(t *testing.T) {
	fixedNow := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	const secret = "whsec_test_secret_123"

	var (
		gotTimestamp string
		gotEvent     string
		gotSig       string
		gotCustom    string
		gotBody      []byte
		hits         atomic.Int32
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		gotTimestamp = r.Header.Get(HeaderTimestamp)
		gotEvent = r.Header.Get(HeaderEvent)
		gotSig = r.Header.Get(HeaderSignature)
		gotCustom = r.Header.Get("X-Custom-Tenant")
		var err error
		gotBody, err = io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	d := NewDispatcher(
		WithAllowPrivate(true),
		WithClock(func() time.Time { return fixedNow }),
		WithRetryOptions(retry.WithInitialDelay(time.Millisecond), retry.WithMaxDelay(5*time.Millisecond)),
	)

	err := d.SendSignedWebhook(t.Context(), WebhookConfig{
		URL:     srv.URL + "/hook",
		Secret:  secret,
		Headers: map[string]string{"X-Custom-Tenant": "acme"},
	}, Notification{
		EventID:   "evt-1",
		EventType: "ACTION_BLOCKED",
		OrgID:     "org-1",
		Summary:   "blocked send_email",
		Severity:  SeverityWarning,
	})
	if err != nil {
		t.Fatalf("SendSignedWebhook: %v", err)
	}

	if hits.Load() != 1 {
		t.Fatalf("expected 1 hit, got %d", hits.Load())
	}
	if gotTimestamp != "1798891200" {
		t.Fatalf("unexpected timestamp header: %q", gotTimestamp)
	}
	if gotEvent != "ACTION_BLOCKED" {
		t.Fatalf("unexpected event header: %q", gotEvent)
	}
	if gotCustom != "acme" {
		t.Fatalf("unexpected custom header: %q", gotCustom)
	}

	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(gotTimestamp))
	mac.Write([]byte("."))
	mac.Write(gotBody)
	wantSig := "v1=" + hex.EncodeToString(mac.Sum(nil))
	if gotSig != wantSig {
		t.Fatalf("signature mismatch: got %q, want %q", gotSig, wantSig)
	}
}

func TestSendSignedWebhookRetriesAndNoRetryOn400(t *testing.T) {
	t.Run("retries on 500 and succeeds", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if attempts.Add(1) < 3 {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		defer srv.Close()

		d := NewDispatcher(
			WithAllowPrivate(true),
			WithRetryOptions(retry.WithMaxAttempts(3), retry.WithInitialDelay(time.Millisecond), retry.WithMaxDelay(5*time.Millisecond)),
		)
		if err := d.SendSignedWebhook(t.Context(), WebhookConfig{URL: srv.URL, Secret: "s"}, Notification{EventType: "TEST"}); err != nil {
			t.Fatalf("expected success after retries, got %v", err)
		}
		if attempts.Load() != 3 {
			t.Fatalf("expected 3 attempts, got %d", attempts.Load())
		}
	})

	t.Run("retries on 429", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if attempts.Add(1) == 1 {
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		d := NewDispatcher(
			WithAllowPrivate(true),
			WithRetryOptions(retry.WithMaxAttempts(3), retry.WithInitialDelay(time.Millisecond), retry.WithMaxDelay(5*time.Millisecond)),
		)
		if err := d.SendSignedWebhook(t.Context(), WebhookConfig{URL: srv.URL, Secret: "s"}, Notification{EventType: "TEST"}); err != nil {
			t.Fatalf("expected success after 429 retry, got %v", err)
		}
		if attempts.Load() != 2 {
			t.Fatalf("expected 2 attempts, got %d", attempts.Load())
		}
	})

	t.Run("does not retry on 400", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			attempts.Add(1)
			http.Error(w, "bad payload", http.StatusBadRequest)
		}))
		defer srv.Close()

		d := NewDispatcher(
			WithAllowPrivate(true),
			WithRetryOptions(retry.WithMaxAttempts(3), retry.WithInitialDelay(time.Millisecond), retry.WithMaxDelay(5*time.Millisecond)),
		)
		err := d.SendSignedWebhook(t.Context(), WebhookConfig{URL: srv.URL, Secret: "s"}, Notification{EventType: "TEST"})
		if err == nil {
			t.Fatal("expected error for HTTP 400")
		}
		if attempts.Load() != 1 {
			t.Fatalf("expected no retry on 400, got %d attempts", attempts.Load())
		}
	})

	t.Run("allowPrivate=false blocks loopback with ErrBlockedAddress", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		d := NewDispatcher(
			WithAllowPrivate(false),
			WithRetryOptions(retry.WithMaxAttempts(3), retry.WithInitialDelay(time.Millisecond)),
		)
		err := d.SendSignedWebhook(t.Context(), WebhookConfig{URL: srv.URL, Secret: "s"}, Notification{EventType: "TEST"})
		if !errors.Is(err, netutil.ErrBlockedAddress) {
			t.Fatalf("expected ErrBlockedAddress, got %v", err)
		}
	})

	t.Run("rejects reserved header override", func(t *testing.T) {
		if _, err := ValidateWebhookHeaders(map[string]string{HeaderSignature: "spoof"}); err == nil {
			t.Fatal("expected reserved signature header to be rejected")
		}
	})
}

func TestParseRetryAfterOverflowGuard(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)

	if d, ok := parseRetryAfter("", now); ok || d != 0 {
		t.Fatalf("empty Retry-After: got (%v, %v)", d, ok)
	}
	if d, ok := parseRetryAfter("5", now); !ok || d != 5*time.Second {
		t.Fatalf("5s Retry-After: got (%v, %v)", d, ok)
	}
	if d, ok := parseRetryAfter("-3", now); !ok || d != 0 {
		t.Fatalf("negative Retry-After: got (%v, %v)", d, ok)
	}
	if d, ok := parseRetryAfter("99999999999999999", now); !ok || d != time.Duration(math.MaxInt64) {
		t.Fatalf("overflow Retry-After: expected MaxInt64, got (%v, %v)", d, ok)
	}
	future := now.Add(12 * time.Second).UTC().Format(http.TimeFormat)
	if d, ok := parseRetryAfter(future, now); !ok || d != 12*time.Second {
		t.Fatalf("HTTP-date Retry-After: got (%v, %v)", d, ok)
	}
}

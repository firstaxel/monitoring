package email_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/firstaxel/monitoring/pkg/email"
	"github.com/firstaxel/monitoring/pkg/retry"
)

func TestRenderTemplatesAndHTMLEscaping(t *testing.T) {
	xss := `<script>alert("xss")</script>`

	cases := []struct {
		name         string
		template     string
		data         map[string]any
		wantSubjPart string
		wantTextPart string
	}{
		{
			name:     "verify_email",
			template: email.TemplateVerifyEmail,
			data: map[string]any{
				"action_url": "https://app.example.com/verify?tok=abc",
				"expires_in": "24 hours",
				"summary":    "Confirm " + xss,
			},
			wantSubjPart: "Verify your email",
			wantTextPart: "24 hours",
		},
		{
			name:     "org_invite",
			template: email.TemplateOrgInvite,
			data: map[string]any{
				"org_name":     "Acme " + xss,
				"inviter_name": "Alice",
				"role":         "DEVELOPER",
				"action_url":   "https://app.example.com/invite/xyz",
			},
			wantSubjPart: "Invitation to join Acme",
			wantTextPart: "DEVELOPER",
		},
		{
			name:     "action_blocked",
			template: email.TemplateActionBlocked,
			data: map[string]any{
				"tool_name": "send_email",
				"run_id":    "run-123",
				"action_id": "act-456",
				"reason":    xss,
			},
			wantSubjPart: "blocked send_email",
			wantTextPart: "run-123",
		},
		{
			name:     "rollback_failed",
			template: email.TemplateRollbackFailed,
			data: map[string]any{
				"run_id":        "run-789",
				"error_message": "io error " + xss,
			},
			wantSubjPart: "rollback failed for run run-789",
			wantTextPart: "io error",
		},
		{
			name:     "quota_warning",
			template: email.TemplateQuotaWarning,
			data: map[string]any{
				"metric":  "actions_intercepted",
				"current": "8000",
				"limit":   "10000",
				"percent": "80",
				"message": xss,
			},
			wantSubjPart: "actions_intercepted reached 80% of quota",
			wantTextPart: "8000",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rendered, err := email.Render(tc.template, tc.data)
			if err != nil {
				t.Fatalf("Render(%s): %v", tc.template, err)
			}
			if !strings.Contains(rendered.Subject, tc.wantSubjPart) {
				t.Errorf("subject %q missing %q", rendered.Subject, tc.wantSubjPart)
			}
			if !strings.Contains(rendered.TextBody, tc.wantTextPart) {
				t.Errorf("text body missing %q", tc.wantTextPart)
			}
			if strings.Contains(rendered.HTMLBody, xss) {
				t.Errorf("HTML body failed to escape XSS payload %q", xss)
			}
			if !strings.Contains(rendered.HTMLBody, "&lt;script&gt;") {
				t.Errorf("HTML body missing escaped script tag")
			}
		})
	}
}

func TestResendSenderRetryAnd4xx(t *testing.T) {
	t.Run("retries on 429 and 500 and sends idempotency header", func(t *testing.T) {
		var (
			attempts   atomic.Int32
			gotAuth    string
			gotIdemKey string
			gotPayload map[string]any
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := attempts.Add(1)
			gotAuth = r.Header.Get("Authorization")
			gotIdemKey = r.Header.Get("Idempotency-Key")
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &gotPayload)
			switch n {
			case 1:
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusTooManyRequests)
			case 2:
				w.WriteHeader(http.StatusInternalServerError)
			default:
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"id":"em_123"}`))
			}
		}))
		defer srv.Close()

		sender, err := email.NewResendSender(email.ResendConfig{
			APIKey:  "re_test_key",
			From:    "noreply@example.com",
			BaseURL: srv.URL,
			RetryOptions: []retry.Option{
				retry.WithMaxAttempts(3),
				retry.WithInitialDelay(time.Millisecond),
				retry.WithMaxDelay(5 * time.Millisecond),
			},
		})
		if err != nil {
			t.Fatalf("NewResendSender: %v", err)
		}

		err = sender.Send(t.Context(), email.Message{
			To:       []string{"user@example.com"},
			Subject:  "Hello",
			TextBody: "world",
			Headers:  map[string]string{"Idempotency-Key": "idem-1"},
		})
		if err != nil {
			t.Fatalf("Send: %v", err)
		}
		if attempts.Load() != 3 {
			t.Fatalf("expected 3 attempts, got %d", attempts.Load())
		}
		if gotAuth != "Bearer re_test_key" {
			t.Fatalf("unexpected Authorization header %q", gotAuth)
		}
		if gotIdemKey != "idem-1" {
			t.Fatalf("unexpected Idempotency-Key header %q", gotIdemKey)
		}
		if gotPayload["subject"] != "Hello" {
			t.Fatalf("unexpected payload: %+v", gotPayload)
		}
	})

	t.Run("does not retry on 400", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			attempts.Add(1)
			http.Error(w, `{"message":"invalid recipient"}`, http.StatusBadRequest)
		}))
		defer srv.Close()

		sender, err := email.NewResendSender(email.ResendConfig{
			APIKey:  "re_test_key",
			From:    "noreply@example.com",
			BaseURL: srv.URL,
			RetryOptions: []retry.Option{
				retry.WithMaxAttempts(3),
				retry.WithInitialDelay(time.Millisecond),
			},
		})
		if err != nil {
			t.Fatalf("NewResendSender: %v", err)
		}

		err = sender.Send(t.Context(), email.Message{
			To:       []string{"user@example.com"},
			Subject:  "Hello",
			TextBody: "world",
		})
		if err == nil {
			t.Fatal("expected error for HTTP 400")
		}
		if attempts.Load() != 1 {
			t.Fatalf("expected no retry on 400, got %d attempts", attempts.Load())
		}
	})
}

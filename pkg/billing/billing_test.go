package billing_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/firstaxel/monitoring/pkg/apperr"
	"github.com/firstaxel/monitoring/pkg/billing"
	billingsqlc "github.com/firstaxel/monitoring/pkg/db/billing/sqlc"
	"github.com/firstaxel/monitoring/pkg/events"
	"github.com/firstaxel/monitoring/pkg/retry"
)

func signStripePayload(secret string, ts int64, payload []byte) string {
	tsStr := strconv.FormatInt(ts, 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(tsStr))
	mac.Write([]byte("."))
	mac.Write(payload)
	return hex.EncodeToString(mac.Sum(nil))
}

func TestVerifyStripeSignature(t *testing.T) {
	const secret = "whsec_stripe_secret"
	payload := []byte(`{"id":"evt_1","type":"checkout.session.completed"}`)
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	ts := now.Unix()

	validSig := signStripePayload(secret, ts, payload)
	validHeader := fmt.Sprintf("t=%d,v1=%s", ts, validSig)

	if err := billing.VerifyStripeSignature(payload, validHeader, secret, now, 5*time.Minute); err != nil {
		t.Fatalf("expected valid signature, got %v", err)
	}

	// Multiple v1 rotation signatures: first old, second matches.
	rotationHeader := fmt.Sprintf("t=%d,v1=deadbeef,v1=%s", ts, validSig)
	if err := billing.VerifyStripeSignature(payload, rotationHeader, secret, now, 5*time.Minute); err != nil {
		t.Fatalf("expected rotation signature accepted, got %v", err)
	}

	// Wrong signature rejected.
	wrongHeader := fmt.Sprintf("t=%d,v1=%s", ts, signStripePayload("wrong", ts, payload))
	if err := billing.VerifyStripeSignature(payload, wrongHeader, secret, now, 5*time.Minute); !errors.Is(err, billing.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature, got %v", err)
	}

	// Stale timestamp outside replay window rejected.
	staleTS := now.Add(-10 * time.Minute).Unix()
	staleHeader := fmt.Sprintf("t=%d,v1=%s", staleTS, signStripePayload(secret, staleTS, payload))
	if err := billing.VerifyStripeSignature(payload, staleHeader, secret, now, 5*time.Minute); !errors.Is(err, billing.ErrSignatureExpired) {
		t.Fatalf("expected ErrSignatureExpired, got %v", err)
	}

	// Conflicting t= values rejected.
	conflictHeader := fmt.Sprintf("t=%d,t=%d,v1=%s", ts, ts+1, validSig)
	if err := billing.VerifyStripeSignature(payload, conflictHeader, secret, now, 5*time.Minute); !errors.Is(err, billing.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for conflicting t=, got %v", err)
	}
}

type stubQuotaRepo struct {
	freePlan billingsqlc.Plan
	sub      billingsqlc.GetSubscriptionWithPlanByOrgRow
	hasSub   bool
	used     int64
}

func (s *stubQuotaRepo) GetPlanByID(context.Context, string) (billingsqlc.Plan, error) {
	return s.freePlan, nil
}

func (s *stubQuotaRepo) GetSubscriptionWithPlanByOrg(context.Context, pgtype.UUID) (billingsqlc.GetSubscriptionWithPlanByOrgRow, error) {
	if !s.hasSub {
		return billingsqlc.GetSubscriptionWithPlanByOrgRow{}, pgx.ErrNoRows
	}
	return s.sub, nil
}

func (s *stubQuotaRepo) SumUsageMetricByOrgAndPeriod(context.Context, billingsqlc.SumUsageMetricByOrgAndPeriodParams) (int64, error) {
	return s.used, nil
}

func TestNoopAndStripeQuotaEnforcer(t *testing.T) {
	ctx := t.Context()
	orgID := "11111111-1111-4111-8111-111111111111"

	noop := billing.NewNoopQuotaEnforcer(45)
	if err := noop.CheckStartRun(ctx, orgID); err != nil {
		t.Fatalf("noop CheckStartRun: %v", err)
	}
	if err := noop.CheckAddMember(ctx, orgID); err != nil {
		t.Fatalf("noop CheckAddMember: %v", err)
	}
	if days, err := noop.RetentionDays(ctx, orgID); err != nil || days != 45 {
		t.Fatalf("noop RetentionDays = (%d, %v), want (45, nil)", days, err)
	}

	bus := events.NewMemoryBus(16)
	var warnings []events.QuotaWarningEvent
	warnCh := make(chan events.QuotaWarningEvent, 4)
	if err := bus.Subscribe(ctx, events.StreamAgentEvents, "quota_sub", events.SubjectQuotaWarning, func(_ context.Context, msg events.Message) error {
		var ev events.QuotaWarningEvent
		if err := json.Unmarshal(msg.Data, &ev); err != nil {
			return err
		}
		warnCh <- ev
		return nil
	}); err != nil {
		t.Fatalf("subscribe quota warnings: %v", err)
	}

	repo := &stubQuotaRepo{
		freePlan: billingsqlc.Plan{
			ID:                 billing.PlanIDFree,
			MonthlyActionLimit: 100,
			RetentionDays:      14,
			MaxMembers:         2,
		},
		used: 80,
	}

	enforcer, err := billing.NewStripeQuotaEnforcer(
		repo,
		billing.WithEventBus(bus),
		billing.WithMemberCounter(billing.MemberCounterFunc(func(context.Context, string) (int64, error) {
			return 2, nil
		})),
		billing.WithEnforcerClock(func() time.Time {
			return time.Date(2027, 1, 15, 10, 0, 0, 0, time.UTC)
		}),
	)
	if err != nil {
		t.Fatalf("NewStripeQuotaEnforcer: %v", err)
	}

	// At 80%, run is allowed and emits 80% QUOTA_WARNING once.
	if err := enforcer.CheckStartRun(ctx, orgID); err != nil {
		t.Fatalf("CheckStartRun at 80%% should pass, got %v", err)
	}
	// Duplicate call in same period should deduplicate warning.
	if err := enforcer.CheckStartRun(ctx, orgID); err != nil {
		t.Fatalf("second CheckStartRun at 80%% should pass, got %v", err)
	}

	// At 100%, run is blocked with 429 and emits 100% QUOTA_WARNING.
	repo.used = 100
	err = enforcer.CheckStartRun(ctx, orgID)
	appErr, ok := errors.AsType[*apperr.Error](err)
	if !ok || appErr.Status != http.StatusTooManyRequests {
		t.Fatalf("expected HTTP 429 at 100%% quota, got %v", err)
	}

	// CheckAddMember blocked at max_members=2.
	err = enforcer.CheckAddMember(ctx, orgID)
	appErr, ok = errors.AsType[*apperr.Error](err)
	if !ok || appErr.Status != http.StatusTooManyRequests {
		t.Fatalf("expected HTTP 429 at max_members, got %v", err)
	}

	// RetentionDays returns plan value.
	if days, err := enforcer.RetentionDays(ctx, orgID); err != nil || days != 14 {
		t.Fatalf("RetentionDays = (%d, %v), want (14, nil)", days, err)
	}

	if err := bus.Close(); err != nil {
		t.Fatalf("bus.Close: %v", err)
	}
	close(warnCh)
	for ev := range warnCh {
		warnings = append(warnings, ev)
	}
	if len(warnings) != 2 {
		t.Fatalf("expected exactly 2 deduplicated QUOTA_WARNING events (80%% and 100%%), got %d: %+v", len(warnings), warnings)
	}
	if warnings[0].Percent != 80 || warnings[1].Percent != 100 {
		t.Fatalf("unexpected warning percents: %+v", warnings)
	}
}

func TestStripeClientOperationsAndRetries(t *testing.T) {
	t.Run("checkout, portal, and meter event with idempotency and retries", func(t *testing.T) {
		var (
			meterAttempts atomic.Int32
			lastIdemKey   string
			lastForm      url.Values
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			parsed, _ := url.ParseQuery(string(raw))
			lastForm = parsed
			lastIdemKey = r.Header.Get("Idempotency-Key")

			switch r.URL.Path {
			case "/v1/checkout/sessions":
				_, _ = w.Write([]byte(`{"id":"cs_1","url":"https://checkout.stripe.com/cs_1"}`))
			case "/v1/billing_portal/sessions":
				_, _ = w.Write([]byte(`{"id":"bps_1","url":"https://billing.stripe.com/bps_1"}`))
			case "/v1/billing/meter_events":
				n := meterAttempts.Add(1)
				if n == 1 {
					w.Header().Set("Retry-After", "0")
					w.WriteHeader(http.StatusTooManyRequests)
					return
				}
				if n == 2 {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"identifier":"meter-1"}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		client, err := billing.NewStripeClient(billing.StripeConfig{
			SecretKey: "sk_test_123",
			BaseURL:   srv.URL,
			RetryOptions: []retry.Option{
				retry.WithMaxAttempts(3),
				retry.WithInitialDelay(time.Millisecond),
				retry.WithMaxDelay(5 * time.Millisecond),
			},
		})
		if err != nil {
			t.Fatalf("NewStripeClient: %v", err)
		}

		cs, err := client.CreateCheckoutSession(t.Context(), billing.CheckoutSessionRequest{
			OrgID:          "org-1",
			PlanID:         "pro",
			PriceID:        "price_123",
			SuccessURL:     "https://app.example.com/ok",
			CancelURL:      "https://app.example.com/cancel",
			IdempotencyKey: "cs-idem-1",
		})
		if err != nil || cs.ID != "cs_1" {
			t.Fatalf("CreateCheckoutSession: %+v err=%v", cs, err)
		}

		ps, err := client.CreateBillingPortalSession(t.Context(), billing.PortalSessionRequest{
			CustomerID:     "cus_1",
			ReturnURL:      "https://app.example.com/billing",
			IdempotencyKey: "bps-idem-1",
		})
		if err != nil || ps.ID != "bps_1" {
			t.Fatalf("CreateBillingPortalSession: %+v err=%v", ps, err)
		}

		if err := client.CreateMeterEvent(t.Context(), billing.MeterEventRequest{
			EventName:        "actions_intercepted",
			StripeCustomerID: "cus_1",
			Value:            42,
			Timestamp:        time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC),
			IdempotencyKey:   "meter-idem-1",
		}); err != nil {
			t.Fatalf("CreateMeterEvent: %v", err)
		}
		if meterAttempts.Load() != 3 {
			t.Fatalf("expected 3 meter attempts, got %d", meterAttempts.Load())
		}
		if lastIdemKey != "meter-idem-1" {
			t.Fatalf("expected Idempotency-Key meter-idem-1, got %q", lastIdemKey)
		}
		if lastForm.Get("identifier") != "meter-idem-1" || lastForm.Get("payload[value]") != "42" {
			t.Fatalf("unexpected meter form payload: %v", lastForm)
		}
	})

	t.Run("does not retry on 400", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			attempts.Add(1)
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"type":"invalid_request_error","code":"parameter_invalid","message":"bad param"}}`))
		}))
		defer srv.Close()

		client, err := billing.NewStripeClient(billing.StripeConfig{
			SecretKey: "sk_test_123",
			BaseURL:   srv.URL,
			RetryOptions: []retry.Option{
				retry.WithMaxAttempts(3),
				retry.WithInitialDelay(time.Millisecond),
			},
		})
		if err != nil {
			t.Fatalf("NewStripeClient: %v", err)
		}

		err = client.CreateMeterEvent(t.Context(), billing.MeterEventRequest{
			EventName:        "actions_intercepted",
			StripeCustomerID: "cus_1",
			Value:            1,
			IdempotencyKey:   "idem-bad",
		})
		if err == nil {
			t.Fatal("expected error for HTTP 400")
		}
		if attempts.Load() != 1 {
			t.Fatalf("expected no retry on 400, got %d attempts", attempts.Load())
		}
	})
}

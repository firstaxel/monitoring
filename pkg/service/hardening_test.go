package service_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"testing"
	"time"

	null "github.com/aarondl/null/v9"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/firstaxel/monitoring/pkg/billing"
	authsqlc "github.com/firstaxel/monitoring/pkg/db/auth/sqlc"
	billingsqlc "github.com/firstaxel/monitoring/pkg/db/billing/sqlc"
	"github.com/firstaxel/monitoring/pkg/events"
	"github.com/firstaxel/monitoring/pkg/service"
)

type stubAuthRepo struct {
	authsqlc.Querier
	lastRevoke authsqlc.RevokeSessionByRefreshTokenHashParams
	revokeRows int64
	revokeHits int
}

func (r *stubAuthRepo) InTx(_ context.Context, fn func(authsqlc.Querier) error) error {
	return fn(r)
}

func (r *stubAuthRepo) TryAdvisoryLock(_ context.Context, _ int64) (func() error, bool, error) {
	return func() error { return nil }, true, nil
}

func (r *stubAuthRepo) RevokeSessionByRefreshTokenHash(_ context.Context, arg authsqlc.RevokeSessionByRefreshTokenHashParams) (int64, error) {
	r.revokeHits++
	r.lastRevoke = arg
	return r.revokeRows, nil
}

func TestLogoutScopesRefreshTokenRevocationByUser(t *testing.T) {
	ctx := t.Context()
	bus := events.NewMemoryBus(8)
	defer func() { _ = bus.Close() }()

	invalidations := make(chan events.AuthInvalidatedEvent, 4)
	if err := bus.Subscribe(ctx, events.StreamAgentEvents, "auth_inv", events.SubjectAuthInvalidated, func(_ context.Context, msg events.Message) error {
		var ev events.AuthInvalidatedEvent
		if err := json.Unmarshal(msg.Data, &ev); err != nil {
			return err
		}
		invalidations <- ev
		return nil
	}); err != nil {
		t.Fatalf("subscribe: %v", err)
	}

	repo := &stubAuthRepo{}
	svc, err := service.NewAuthService(repo, service.AuthConfig{
		JWTSigningKey: "0123456789abcdef0123456789abcdef",
	}, service.WithAuthEventBus(bus))
	if err != nil {
		t.Fatalf("NewAuthService: %v", err)
	}

	const (
		userA   = "11111111-1111-4111-8111-111111111111"
		refresh = "refresh-token-value"
	)

	// Missing UserID with RefreshToken must fail validation without querying DB.
	if err := svc.Logout(ctx, service.LogoutRequest{RefreshToken: refresh}); err == nil {
		t.Fatal("expected error when user_id is missing for refresh_token logout")
	}
	if repo.revokeHits != 0 {
		t.Fatalf("expected 0 revoke calls on missing user_id, got %d", repo.revokeHits)
	}

	// Non-matching owner (0 rows affected) passes user_id and emits no invalidation event.
	repo.revokeRows = 0
	if err := svc.Logout(ctx, service.LogoutRequest{UserID: userA, RefreshToken: refresh}); err != nil {
		t.Fatalf("Logout non-owner: %v", err)
	}
	sum := sha256.Sum256([]byte(refresh))
	wantHash := hex.EncodeToString(sum[:])
	if repo.lastRevoke.UserID.String() != userA || repo.lastRevoke.RefreshTokenHash != wantHash {
		t.Fatalf("unexpected RevokeSessionByRefreshTokenHash args: %+v", repo.lastRevoke)
	}

	select {
	case ev := <-invalidations:
		t.Fatalf("expected no invalidation event when 0 rows revoked, got %+v", ev)
	default:
	}

	// Matching owner (1 row affected) emits session invalidation event.
	repo.revokeRows = 1
	if err := svc.Logout(ctx, service.LogoutRequest{UserID: userA, RefreshToken: refresh}); err != nil {
		t.Fatalf("Logout owner: %v", err)
	}

	select {
	case ev := <-invalidations:
		if ev.Kind != "session" || ev.UserID != userA || ev.Key != wantHash {
			t.Fatalf("unexpected invalidation event: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for auth invalidation event")
	}
}

type stubBillingRepo struct {
	billingsqlc.Querier
	existing     billingsqlc.GetSubscriptionWithPlanByOrgRow
	hasExisting  bool
	lastUpsert   billingsqlc.UpsertSubscriptionParams
	buckets      []billingsqlc.ListUnsyncedUsageBucketsRow
	markedParams []billingsqlc.MarkUsageBucketSyncedParams
}

func (r *stubBillingRepo) InTx(_ context.Context, fn func(billingsqlc.Querier) error) error {
	return fn(r)
}

func (r *stubBillingRepo) TryAdvisoryLock(_ context.Context, _ int64) (func() error, bool, error) {
	return func() error { return nil }, true, nil
}

func (r *stubBillingRepo) RecordStripeEvent(_ context.Context, _ billingsqlc.RecordStripeEventParams) (int64, error) {
	return 1, nil
}

func (r *stubBillingRepo) GetPlanByID(_ context.Context, id string) (billingsqlc.Plan, error) {
	return billingsqlc.Plan{ID: id, Name: id}, nil
}

func (r *stubBillingRepo) GetSubscriptionWithPlanByOrg(_ context.Context, _ pgtype.UUID) (billingsqlc.GetSubscriptionWithPlanByOrgRow, error) {
	if !r.hasExisting {
		return billingsqlc.GetSubscriptionWithPlanByOrgRow{}, pgx.ErrNoRows
	}
	return r.existing, nil
}

func (r *stubBillingRepo) UpsertSubscription(_ context.Context, arg billingsqlc.UpsertSubscriptionParams) (billingsqlc.Subscription, error) {
	r.lastUpsert = arg
	return billingsqlc.Subscription{
		OrgID:                arg.OrgID,
		StripeCustomerID:     arg.StripeCustomerID,
		StripeSubscriptionID: arg.StripeSubscriptionID,
		PlanID:               arg.PlanID,
		Status:               arg.Status,
		CurrentPeriodStart:   arg.CurrentPeriodStart,
		CurrentPeriodEnd:     arg.CurrentPeriodEnd,
		CancelAtPeriodEnd:    arg.CancelAtPeriodEnd,
	}, nil
}

func (r *stubBillingRepo) ListUnsyncedUsageBuckets(_ context.Context, _ billingsqlc.ListUnsyncedUsageBucketsParams) ([]billingsqlc.ListUnsyncedUsageBucketsRow, error) {
	return r.buckets, nil
}

func (r *stubBillingRepo) MarkUsageBucketSynced(_ context.Context, arg billingsqlc.MarkUsageBucketSyncedParams) (int64, error) {
	r.markedParams = append(r.markedParams, arg)
	return 1, nil
}

type recordingStripeClient struct {
	meterEvents []billing.MeterEventRequest
}

func (c *recordingStripeClient) CreateCheckoutSession(context.Context, billing.CheckoutSessionRequest) (billing.CheckoutSession, error) {
	return billing.CheckoutSession{}, nil
}

func (c *recordingStripeClient) CreateBillingPortalSession(context.Context, billing.PortalSessionRequest) (billing.PortalSession, error) {
	return billing.PortalSession{}, nil
}

func (c *recordingStripeClient) CreateMeterEvent(_ context.Context, req billing.MeterEventRequest) error {
	c.meterEvents = append(c.meterEvents, req)
	return nil
}

func signTestStripeWebhook(secret string, now time.Time, payload []byte) string {
	ts := strconv.FormatInt(now.UTC().Unix(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts))
	mac.Write([]byte("."))
	mac.Write(payload)
	return fmt.Sprintf("t=%s,v1=%s", ts, hex.EncodeToString(mac.Sum(nil)))
}

func TestApplyCheckoutCompletedOutOfOrderAndReplacement(t *testing.T) {
	const (
		webhookSecret = "whsec_hardening"
		orgID         = "22222222-2222-4222-8222-222222222222"
	)
	now := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)
	periodStart := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	periodEnd := time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)

	var orgUUID pgtype.UUID
	if err := orgUUID.Scan(orgID); err != nil {
		t.Fatalf("scan orgUUID: %v", err)
	}

	makePayload := func(eventID, subID string) []byte {
		return fmt.Appendf(nil, `{"id":%q,"type":"checkout.session.completed","data":{"object":{"client_reference_id":%q,"customer":"cus_1","subscription":%q,"metadata":{"plan_id":"pro"}}}}`, eventID, orgID, subID)
	}

	// 1. Out-of-order: customer.subscription.updated already stored sub_123 as trialing with period dates.
	repo := &stubBillingRepo{
		hasExisting: true,
		existing: billingsqlc.GetSubscriptionWithPlanByOrgRow{
			OrgID:                orgUUID,
			StripeCustomerID:     null.StringFrom("cus_1"),
			StripeSubscriptionID: null.StringFrom("sub_123"),
			PlanID:               "pro",
			Status:               billing.SubscriptionStatusTrialing,
			CurrentPeriodStart:   pgtype.Timestamptz{Time: periodStart, Valid: true},
			CurrentPeriodEnd:     pgtype.Timestamptz{Time: periodEnd, Valid: true},
			CancelAtPeriodEnd:    true,
		},
	}
	svc := service.NewBillingService(
		repo,
		service.WithBillingWebhookSecret(webhookSecret),
		service.WithBillingClock(func() time.Time { return now }),
	)

	payload := makePayload("evt_same_sub", "sub_123")
	if err := svc.HandleStripeWebhook(t.Context(), payload, signTestStripeWebhook(webhookSecret, now, payload)); err != nil {
		t.Fatalf("HandleStripeWebhook same sub: %v", err)
	}
	if repo.lastUpsert.Status != billing.SubscriptionStatusTrialing ||
		!repo.lastUpsert.CancelAtPeriodEnd ||
		!repo.lastUpsert.CurrentPeriodStart.Valid || !repo.lastUpsert.CurrentPeriodStart.Time.Equal(periodStart) ||
		!repo.lastUpsert.CurrentPeriodEnd.Valid || !repo.lastUpsert.CurrentPeriodEnd.Time.Equal(periodEnd) {
		t.Fatalf("expected existing status/period/cancel flag preserved, got %+v", repo.lastUpsert)
	}

	// 2. Replacement subscription sub_new clears stale period and resets status to active.
	replacePayload := makePayload("evt_new_sub", "sub_new")
	if err := svc.HandleStripeWebhook(t.Context(), replacePayload, signTestStripeWebhook(webhookSecret, now, replacePayload)); err != nil {
		t.Fatalf("HandleStripeWebhook replacement sub: %v", err)
	}
	if repo.lastUpsert.Status != billing.SubscriptionStatusActive ||
		repo.lastUpsert.CancelAtPeriodEnd ||
		repo.lastUpsert.CurrentPeriodStart.Valid ||
		repo.lastUpsert.CurrentPeriodEnd.Valid {
		t.Fatalf("expected replacement subscription to reset status and clear stale period, got %+v", repo.lastUpsert)
	}
}

func TestFlushUnsyncedUsageCustomStripeMeterEventName(t *testing.T) {
	now := time.Date(2027, 1, 15, 12, 30, 0, 0, time.UTC)
	bucketTime := time.Date(2027, 1, 15, 11, 0, 0, 0, time.UTC)
	const orgID = "33333333-3333-4333-8333-333333333333"
	var orgUUID pgtype.UUID
	if err := orgUUID.Scan(orgID); err != nil {
		t.Fatalf("scan orgUUID: %v", err)
	}

	repo := &stubBillingRepo{
		buckets: []billingsqlc.ListUnsyncedUsageBucketsRow{
			{
				OrgID:            orgUUID,
				PeriodStart:      pgtype.Timestamptz{Time: bucketTime, Valid: true},
				Metric:           billing.MetricActionsIntercepted,
				Count:            12,
				SyncedCount:      2,
				StripeCustomerID: null.StringFrom("cus_meter"),
			},
			{
				OrgID:            orgUUID,
				PeriodStart:      pgtype.Timestamptz{Time: bucketTime, Valid: true},
				Metric:           billing.MetricSnapshotBytes,
				Count:            1024,
				SyncedCount:      0,
				StripeCustomerID: null.StringFrom("cus_meter"),
			},
		},
	}

	stripeClient := &recordingStripeClient{}
	svc := service.NewBillingService(
		repo,
		service.WithBillingStripeClient(stripeClient),
		service.WithStripeMeterEventName("custom_actions_meter"),
		service.WithBillingClock(func() time.Time { return now }),
	)

	res, err := svc.FlushUnsyncedUsage(t.Context())
	if err != nil {
		t.Fatalf("FlushUnsyncedUsage: %v", err)
	}
	if res.Flushed != 2 || res.Skipped != 0 || res.Failed != 0 {
		t.Fatalf("unexpected flush result: %+v", res)
	}
	if len(stripeClient.meterEvents) != 2 {
		t.Fatalf("expected 2 meter events, got %d", len(stripeClient.meterEvents))
	}

	actionsEv := stripeClient.meterEvents[0]
	wantActionsKey := fmt.Sprintf("%s:%s:%s:2", orgID, bucketTime.Format(time.RFC3339), billing.MetricActionsIntercepted)
	if actionsEv.EventName != "custom_actions_meter" || actionsEv.Value != 10 || actionsEv.IdempotencyKey != wantActionsKey {
		t.Fatalf("unexpected actions meter event: %+v (want key %q)", actionsEv, wantActionsKey)
	}

	bytesEv := stripeClient.meterEvents[1]
	if bytesEv.EventName != billing.MetricSnapshotBytes || bytesEv.Value != 1024 {
		t.Fatalf("unexpected snapshot_bytes meter event: %+v", bytesEv)
	}

	if len(repo.markedParams) != 2 || repo.markedParams[0].Metric != billing.MetricActionsIntercepted {
		t.Fatalf("expected canonical bucket metric persisted, got %+v", repo.markedParams)
	}
}

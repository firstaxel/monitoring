package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"

	null "github.com/aarondl/null/v9"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/firstaxel/monitoring/pkg/apperr"
	"github.com/firstaxel/monitoring/pkg/billing"
	"github.com/firstaxel/monitoring/pkg/db"
	billingsqlc "github.com/firstaxel/monitoring/pkg/db/billing/sqlc"
	"github.com/firstaxel/monitoring/pkg/events"
)

const (
	defaultBillingFlushBatchSize    int32 = 500
	billingFlushAdvisoryLockKey     int64 = 0x62696c6c_666c7573 // "billflus"
	authInvalidationKindQuota             = "quota"
	stripeEventCheckoutCompleted          = "checkout.session.completed"
	stripeEventSubscriptionUpdated        = "customer.subscription.updated"
	stripeEventSubscriptionDeleted        = "customer.subscription.deleted"
	stripeEventInvoicePaymentFailed       = "invoice.payment_failed"
)

// BillingRepository defines the billing_db data access methods required by
// BillingService. *billingdb.DB satisfies this interface.
type BillingRepository interface {
	billingsqlc.Querier
	InTx(ctx context.Context, fn func(billingsqlc.Querier) error) error
	TryAdvisoryLock(ctx context.Context, key int64) (unlock func() error, locked bool, err error)
}

// StripeClient defines the minimal Stripe REST API operations required by
// BillingService. *billing.StripeClient satisfies this interface.
type StripeClient interface {
	CreateCheckoutSession(ctx context.Context, req billing.CheckoutSessionRequest) (billing.CheckoutSession, error)
	CreateBillingPortalSession(ctx context.Context, req billing.PortalSessionRequest) (billing.PortalSession, error)
	CreateMeterEvent(ctx context.Context, req billing.MeterEventRequest) error
}

var _ StripeClient = (*billing.StripeClient)(nil)

// Plan describes a billing tier, its limits, and enabled feature flags.
type Plan struct {
	ID                 string
	Name               string
	StripePriceID      *string
	MonthlyActionLimit int64
	RetentionDays      int32
	MaxMembers         int32
	AllowApprovals     bool
	AllowSSO           bool
	CreatedAt          time.Time
}

// Subscription represents an organization's active or default billing plan.
type Subscription struct {
	OrgID                string
	StripeCustomerID     *string
	StripeSubscriptionID *string
	PlanID               string
	Status               string
	CurrentPeriodStart   *time.Time
	CurrentPeriodEnd     *time.Time
	CancelAtPeriodEnd    bool
	UpdatedAt            time.Time
	Plan                 Plan
}

// UsageMetric summarizes consumption for one metered metric in a period.
type UsageMetric struct {
	Metric string
	Count  int64
	Limit  int64
}

// UsageSummary aggregates an organization's usage across a billing period.
type UsageSummary struct {
	OrgID              string
	PeriodStart        time.Time
	PeriodEnd          time.Time
	Metrics            []UsageMetric
	ActionsIntercepted int64
	ActionLimit        int64
	SnapshotBytes      int64
}

// CreateCheckoutSessionRequest carries parameters for starting a Stripe Checkout session.
type CreateCheckoutSessionRequest struct {
	OrgID          string
	PlanID         string
	SuccessURL     string
	CancelURL      string
	CustomerEmail  *string
	IdempotencyKey string
}

// CheckoutSessionResult returns the created Stripe Checkout session reference.
type CheckoutSessionResult struct {
	SessionID string
	URL       string
}

// CreateBillingPortalSessionRequest carries parameters for opening a Stripe Billing Portal session.
type CreateBillingPortalSessionRequest struct {
	OrgID          string
	ReturnURL      string
	IdempotencyKey string
}

// BillingPortalSessionResult returns the created Stripe Billing Portal session reference.
type BillingPortalSessionResult struct {
	SessionID string
	URL       string
}

// RecordUsageRequest increments an hourly usage bucket for an organization.
type RecordUsageRequest struct {
	OrgID       string
	Metric      string
	Delta       int64
	PeriodStart time.Time
}

// FlushUsageResult reports how many finalized usage buckets were synced,
// skipped due to concurrent updates, or failed to report to Stripe.
type FlushUsageResult struct {
	Flushed int
	Skipped int
	Failed  int
}

// BillingOption configures optional collaborators on BillingService.
type BillingOption func(*BillingService)

// WithBillingStripeClient attaches the Stripe REST client used for checkout,
// portal sessions, and meter event reporting.
func WithBillingStripeClient(client StripeClient) BillingOption {
	return func(s *BillingService) {
		s.stripe = client
	}
}

// WithBillingWebhookSecret configures the HMAC signing secret used to verify
// incoming Stripe webhooks.
func WithBillingWebhookSecret(secret string) BillingOption {
	return func(s *BillingService) {
		s.webhookSecret = strings.TrimSpace(secret)
	}
}

// WithBillingWebhookTolerance overrides the allowed replay window for
// Stripe-Signature timestamps.
func WithBillingWebhookTolerance(tolerance time.Duration) BillingOption {
	return func(s *BillingService) {
		if tolerance > 0 {
			s.webhookTolerance = tolerance
		}
	}
}

// WithBillingEventBus attaches the event bus used to publish cache invalidation
// events when subscriptions change.
func WithBillingEventBus(bus events.Bus) BillingOption {
	return func(s *BillingService) {
		s.bus = bus
	}
}

// WithBillingClock overrides the clock used for billing periods and webhook verification.
func WithBillingClock(now func() time.Time) BillingOption {
	return func(s *BillingService) {
		if now != nil {
			s.now = now
		}
	}
}

// WithBillingFlushBatchSize overrides the maximum number of usage buckets
// processed per FlushUnsyncedUsage call.
func WithBillingFlushBatchSize(size int32) BillingOption {
	return func(s *BillingService) {
		if size > 0 {
			s.flushBatchSize = size
		}
	}
}

// WithStripeMeterEventName overrides the Stripe Billing Meter event name sent
// for billing.MetricActionsIntercepted buckets while preserving canonical
// usage_buckets.metric values and idempotency keys. Empty values retain
// billing.MetricActionsIntercepted ("actions_intercepted").
func WithStripeMeterEventName(name string) BillingOption {
	return func(s *BillingService) {
		if trimmed := strings.TrimSpace(name); trimmed != "" {
			s.meterEventName = trimmed
		}
	}
}

// BillingService manages plans, subscriptions, Stripe Checkout/Portal sessions,
// idempotent webhook processing, and hourly metered usage sync.
type BillingService struct {
	repo             BillingRepository
	stripe           StripeClient
	webhookSecret    string
	webhookTolerance time.Duration
	bus              events.Bus
	now              func() time.Time
	flushBatchSize   int32
	meterEventName   string
}

// NewBillingService constructs a BillingService backed by repo.
func NewBillingService(repo BillingRepository, opts ...BillingOption) *BillingService {
	s := &BillingService{
		repo:             repo,
		webhookTolerance: billing.DefaultWebhookTolerance,
		now:              time.Now,
		flushBatchSize:   defaultBillingFlushBatchSize,
		meterEventName:   billing.MetricActionsIntercepted,
	}
	for _, opt := range opts {
		opt(s)
	}

	return s
}

// ListPlans returns all configured billing plans ordered by tier limit.
func (s *BillingService) ListPlans(ctx context.Context) ([]Plan, error) {
	rows, err := s.repo.ListPlans(ctx)
	if err != nil {
		return nil, fmt.Errorf("list plans: %w", err)
	}

	plans := make([]Plan, 0, len(rows))
	for _, row := range rows {
		plans = append(plans, planFromRow(row))
	}

	return plans, nil
}

// GetSubscription returns the organization's current subscription, synthesizing
// an active free-tier subscription when no persisted row exists.
func (s *BillingService) GetSubscription(ctx context.Context, orgID string) (Subscription, error) {
	orgUUID, err := parseUUID("org_id", orgID)
	if err != nil {
		return Subscription{}, err
	}

	sub, _, _, err := s.loadSubscriptionAndPeriod(ctx, orgUUID)

	return sub, err
}

// GetUsage returns aggregated usage totals for orgID over [periodStart, periodEnd).
// When both timestamps are zero, the organization's active billing period (or
// current UTC calendar month) is used.
func (s *BillingService) GetUsage(ctx context.Context, orgID string, periodStart, periodEnd time.Time) (UsageSummary, error) {
	orgUUID, err := parseUUID("org_id", orgID)
	if err != nil {
		return UsageSummary{}, err
	}

	sub, defaultStart, defaultEnd, err := s.loadSubscriptionAndPeriod(ctx, orgUUID)
	if err != nil {
		return UsageSummary{}, err
	}

	start, end := defaultStart, defaultEnd
	switch {
	case periodStart.IsZero() && periodEnd.IsZero():
		// Keep default period.
	case periodStart.IsZero() || periodEnd.IsZero():
		return UsageSummary{}, validationError("period_start and period_end must both be provided or both omitted")
	default:
		start = periodStart.UTC()
		end = periodEnd.UTC()
		if !end.After(start) {
			return UsageSummary{}, validationError("period_end must be after period_start")
		}
	}

	rows, err := s.repo.SumUsageByOrgAndPeriod(ctx, billingsqlc.SumUsageByOrgAndPeriodParams{
		OrgID:       orgUUID,
		PeriodStart: pgtype.Timestamptz{Time: start, Valid: true},
		PeriodEnd:   pgtype.Timestamptz{Time: end, Valid: true},
	})
	if err != nil {
		return UsageSummary{}, fmt.Errorf("sum usage for org %s: %w", formatUUID(orgUUID), err)
	}

	totals := make(map[string]int64, len(rows))
	for _, row := range rows {
		totals[row.Metric] = row.Total
	}

	actions := totals[billing.MetricActionsIntercepted]
	snapshotBytes := totals[billing.MetricSnapshotBytes]
	actionLimit := sub.Plan.MonthlyActionLimit

	return UsageSummary{
		OrgID:       formatUUID(orgUUID),
		PeriodStart: start,
		PeriodEnd:   end,
		Metrics: []UsageMetric{
			{
				Metric: billing.MetricActionsIntercepted,
				Count:  actions,
				Limit:  actionLimit,
			},
			{
				Metric: billing.MetricSnapshotBytes,
				Count:  snapshotBytes,
				Limit:  0,
			},
		},
		ActionsIntercepted: actions,
		ActionLimit:        actionLimit,
		SnapshotBytes:      snapshotBytes,
	}, nil
}

// CreateCheckoutSession creates a Stripe Checkout session to subscribe orgID
// to req.PlanID.
func (s *BillingService) CreateCheckoutSession(ctx context.Context, req CreateCheckoutSessionRequest) (CheckoutSessionResult, error) {
	orgUUID, err := parseUUID("org_id", req.OrgID)
	if err != nil {
		return CheckoutSessionResult{}, err
	}

	planID := strings.TrimSpace(req.PlanID)
	if planID == "" {
		return CheckoutSessionResult{}, validationError("plan_id is required")
	}

	successURL, err := validateBillingRedirectURL("success_url", req.SuccessURL)
	if err != nil {
		return CheckoutSessionResult{}, err
	}
	cancelURL, err := validateBillingRedirectURL("cancel_url", req.CancelURL)
	if err != nil {
		return CheckoutSessionResult{}, err
	}

	customerEmail := ""
	if req.CustomerEmail != nil && strings.TrimSpace(*req.CustomerEmail) != "" {
		parsed, parseErr := mail.ParseAddress(strings.TrimSpace(*req.CustomerEmail))
		if parseErr != nil {
			return CheckoutSessionResult{}, validationError("customer_email must be a valid email address")
		}
		customerEmail = parsed.Address
	}

	if s.stripe == nil {
		return CheckoutSessionResult{}, apperr.New(http.StatusServiceUnavailable, "stripe client is not configured", nil)
	}

	plan, err := s.repo.GetPlanByID(ctx, planID)
	if err != nil {
		if db.IsNotFound(err) {
			return CheckoutSessionResult{}, notFoundError("plan not found")
		}

		return CheckoutSessionResult{}, fmt.Errorf("get plan %q: %w", planID, err)
	}

	if !plan.StripePriceID.Valid || strings.TrimSpace(plan.StripePriceID.String) == "" {
		return CheckoutSessionResult{}, validationError("selected plan does not support self-serve checkout")
	}

	customerID := ""
	existing, err := s.repo.GetSubscriptionWithPlanByOrg(ctx, orgUUID)
	if err == nil && existing.StripeCustomerID.Valid {
		customerID = strings.TrimSpace(existing.StripeCustomerID.String)
	} else if err != nil && !db.IsNotFound(err) {
		return CheckoutSessionResult{}, fmt.Errorf("load subscription for org %s: %w", formatUUID(orgUUID), err)
	}

	session, err := s.stripe.CreateCheckoutSession(ctx, billing.CheckoutSessionRequest{
		OrgID:          formatUUID(orgUUID),
		PlanID:         plan.ID,
		PriceID:        strings.TrimSpace(plan.StripePriceID.String),
		CustomerID:     customerID,
		CustomerEmail:  customerEmail,
		SuccessURL:     successURL,
		CancelURL:      cancelURL,
		IdempotencyKey: strings.TrimSpace(req.IdempotencyKey),
	})
	if err != nil {
		return CheckoutSessionResult{}, fmt.Errorf("create stripe checkout session: %w", err)
	}

	return CheckoutSessionResult{
		SessionID: session.ID,
		URL:       session.URL,
	}, nil
}

// CreateBillingPortalSession opens a Stripe Billing Portal session for an
// organization that already has a linked Stripe customer ID.
func (s *BillingService) CreateBillingPortalSession(ctx context.Context, req CreateBillingPortalSessionRequest) (BillingPortalSessionResult, error) {
	orgUUID, err := parseUUID("org_id", req.OrgID)
	if err != nil {
		return BillingPortalSessionResult{}, err
	}

	returnURL, err := validateBillingRedirectURL("return_url", req.ReturnURL)
	if err != nil {
		return BillingPortalSessionResult{}, err
	}

	if s.stripe == nil {
		return BillingPortalSessionResult{}, apperr.New(http.StatusServiceUnavailable, "stripe client is not configured", nil)
	}

	sub, err := s.repo.GetSubscriptionWithPlanByOrg(ctx, orgUUID)
	if err != nil {
		if db.IsNotFound(err) {
			return BillingPortalSessionResult{}, validationError("organization does not have an active billing customer")
		}

		return BillingPortalSessionResult{}, fmt.Errorf("load subscription for org %s: %w", formatUUID(orgUUID), err)
	}

	if !sub.StripeCustomerID.Valid || strings.TrimSpace(sub.StripeCustomerID.String) == "" {
		return BillingPortalSessionResult{}, validationError("organization does not have an active billing customer")
	}

	session, err := s.stripe.CreateBillingPortalSession(ctx, billing.PortalSessionRequest{
		CustomerID:     strings.TrimSpace(sub.StripeCustomerID.String),
		ReturnURL:      returnURL,
		IdempotencyKey: strings.TrimSpace(req.IdempotencyKey),
	})
	if err != nil {
		return BillingPortalSessionResult{}, fmt.Errorf("create stripe billing portal session: %w", err)
	}

	return BillingPortalSessionResult{
		SessionID: session.ID,
		URL:       session.URL,
	}, nil
}

// RecordUsage atomically adds req.Delta to the organization's UTC hourly usage
// bucket for req.Metric.
func (s *BillingService) RecordUsage(ctx context.Context, req RecordUsageRequest) error {
	orgUUID, err := parseUUID("org_id", req.OrgID)
	if err != nil {
		return err
	}

	metric := strings.TrimSpace(req.Metric)
	if metric != billing.MetricActionsIntercepted && metric != billing.MetricSnapshotBytes {
		return validationError(fmt.Sprintf("unsupported usage metric %q", req.Metric))
	}
	if req.Delta < 0 {
		return validationError("delta must not be negative")
	}
	if req.Delta == 0 {
		return nil
	}

	periodStart := req.PeriodStart
	if periodStart.IsZero() {
		periodStart = s.now()
	}
	bucketStart := billing.TruncateHourUTC(periodStart)

	if _, err := s.repo.IncrementUsageBucket(ctx, billingsqlc.IncrementUsageBucketParams{
		OrgID:       orgUUID,
		PeriodStart: pgtype.Timestamptz{Time: bucketStart, Valid: true},
		Metric:      metric,
		Count:       req.Delta,
	}); err != nil {
		return fmt.Errorf("increment usage bucket: %w", err)
	}

	return nil
}

// FlushUnsyncedUsage sends finalized hourly usage buckets (period_start before
// the current UTC hour) for Stripe-linked organizations to Stripe's Meter
// Events API using deterministic idempotency keys.
func (s *BillingService) FlushUnsyncedUsage(ctx context.Context) (FlushUsageResult, error) {
	if s.stripe == nil {
		return FlushUsageResult{}, nil
	}

	unlock, locked, err := s.repo.TryAdvisoryLock(ctx, billingFlushAdvisoryLockKey)
	if err != nil {
		return FlushUsageResult{}, fmt.Errorf("acquire billing flush lock: %w", err)
	}
	if !locked {
		return FlushUsageResult{}, nil
	}
	defer func() {
		if unlockErr := unlock(); unlockErr != nil {
			slog.WarnContext(ctx, "failed to release billing flush lock", slog.Any("error", unlockErr))
		}
	}()

	before := billing.TruncateHourUTC(s.now())
	buckets, err := s.repo.ListUnsyncedUsageBuckets(ctx, billingsqlc.ListUnsyncedUsageBucketsParams{
		Before:     pgtype.Timestamptz{Time: before, Valid: true},
		LimitCount: s.flushBatchSize,
	})
	if err != nil {
		return FlushUsageResult{}, fmt.Errorf("list unsynced usage buckets: %w", err)
	}

	var (
		result FlushUsageResult
		errs   []error
	)

	for _, bucket := range buckets {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return result, fmt.Errorf("flush unsynced usage interrupted: %w", ctxErr)
		}

		delta := bucket.Count - bucket.SyncedCount
		if delta <= 0 {
			result.Skipped++

			continue
		}

		orgID := formatUUID(bucket.OrgID)
		periodUTC := bucket.PeriodStart.Time.UTC()
		idempotencyKey := fmt.Sprintf("%s:%s:%s", orgID, periodUTC.Format(time.RFC3339), bucket.Metric)
		if bucket.SyncedCount > 0 {
			idempotencyKey = fmt.Sprintf("%s:%d", idempotencyKey, bucket.SyncedCount)
		}

		eventName := bucket.Metric
		if bucket.Metric == billing.MetricActionsIntercepted && s.meterEventName != "" {
			eventName = s.meterEventName
		}

		if err := s.stripe.CreateMeterEvent(ctx, billing.MeterEventRequest{
			EventName:        eventName,
			StripeCustomerID: strings.TrimSpace(bucket.StripeCustomerID.String),
			Value:            delta,
			Timestamp:        periodUTC,
			IdempotencyKey:   idempotencyKey,
		}); err != nil {
			result.Failed++
			errs = append(errs, fmt.Errorf("org %s metric %s period %s: %w", orgID, bucket.Metric, periodUTC.Format(time.RFC3339), err))
			slog.WarnContext(ctx, "failed to sync usage bucket to Stripe",
				slog.String("org_id", orgID),
				slog.String("metric", bucket.Metric),
				slog.String("period_start", periodUTC.Format(time.RFC3339)),
				slog.Any("error", err),
			)

			continue
		}

		updated, err := s.repo.MarkUsageBucketSynced(ctx, billingsqlc.MarkUsageBucketSyncedParams{
			OrgID:               bucket.OrgID,
			PeriodStart:         bucket.PeriodStart,
			Metric:              bucket.Metric,
			SyncedDelta:         delta,
			ExpectedSyncedCount: bucket.SyncedCount,
		})
		if err != nil {
			result.Failed++
			errs = append(errs, fmt.Errorf("mark synced org %s metric %s period %s: %w", orgID, bucket.Metric, periodUTC.Format(time.RFC3339), err))
			slog.WarnContext(ctx, "failed to mark usage bucket synced",
				slog.String("org_id", orgID),
				slog.String("metric", bucket.Metric),
				slog.String("period_start", periodUTC.Format(time.RFC3339)),
				slog.Any("error", err),
			)

			continue
		}

		if updated == 0 {
			result.Skipped++
		} else {
			result.Flushed++
		}
	}

	return result, errors.Join(errs...)
}

type stripeWebhookEvent struct {
	ID   string `json:"id"`
	Type string `json:"type"`
	Data struct {
		Object json.RawMessage `json:"object"`
	} `json:"data"`
}

type stripeCheckoutObject struct {
	ClientReferenceID string            `json:"client_reference_id"`
	Customer          string            `json:"customer"`
	Subscription      string            `json:"subscription"`
	Metadata          map[string]string `json:"metadata"`
}

type stripeSubscriptionObject struct {
	ID                 string            `json:"id"`
	Customer           string            `json:"customer"`
	Status             string            `json:"status"`
	CurrentPeriodStart int64             `json:"current_period_start"`
	CurrentPeriodEnd   int64             `json:"current_period_end"`
	CancelAtPeriodEnd  bool              `json:"cancel_at_period_end"`
	Metadata           map[string]string `json:"metadata"`
	Items              struct {
		Data []struct {
			CurrentPeriodStart int64 `json:"current_period_start"`
			CurrentPeriodEnd   int64 `json:"current_period_end"`
			Price              struct {
				ID string `json:"id"`
			} `json:"price"`
		} `json:"data"`
	} `json:"items"`
}

type stripeInvoiceObject struct {
	Customer     string `json:"customer"`
	Subscription string `json:"subscription"`
	Parent       struct {
		SubscriptionDetails struct {
			Subscription string `json:"subscription"`
		} `json:"subscription_details"`
	} `json:"parent"`
}

// HandleStripeWebhook verifies the Stripe-Signature header and processes
// supported subscription lifecycle events idempotently inside a transaction.
// Duplicate event IDs return nil without re-applying mutations.
func (s *BillingService) HandleStripeWebhook(ctx context.Context, payload []byte, signatureHeader string) error {
	if s.webhookSecret == "" {
		return apperr.New(http.StatusServiceUnavailable, "stripe webhook secret is not configured", nil)
	}

	if err := billing.VerifyStripeSignature(payload, signatureHeader, s.webhookSecret, s.now(), s.webhookTolerance); err != nil {
		return apperr.New(http.StatusUnauthorized, "invalid stripe webhook signature", err)
	}

	var ev stripeWebhookEvent
	if err := json.Unmarshal(payload, &ev); err != nil {
		return validationError("invalid stripe event JSON")
	}

	eventID := strings.TrimSpace(ev.ID)
	eventType := strings.TrimSpace(ev.Type)
	if eventID == "" || eventType == "" {
		return validationError("stripe event id and type are required")
	}

	var invalidatedOrgID string
	err := s.repo.InTx(ctx, func(q billingsqlc.Querier) error {
		inserted, err := q.RecordStripeEvent(ctx, billingsqlc.RecordStripeEventParams{
			EventID:   eventID,
			EventType: eventType,
		})
		if err != nil {
			return fmt.Errorf("record stripe event %s: %w", eventID, err)
		}
		if inserted == 0 {
			return nil
		}

		orgID, err := s.applyStripeEvent(ctx, q, eventType, ev.Data.Object)
		if err != nil {
			return err
		}
		invalidatedOrgID = orgID

		return nil
	})
	if err != nil {
		return err
	}

	if invalidatedOrgID != "" {
		s.publishQuotaInvalidated(ctx, invalidatedOrgID)
	}

	return nil
}

func (s *BillingService) applyStripeEvent(
	ctx context.Context,
	q billingsqlc.Querier,
	eventType string,
	rawObj json.RawMessage,
) (string, error) {
	switch eventType {
	case stripeEventCheckoutCompleted:
		return s.applyCheckoutCompleted(ctx, q, rawObj)
	case stripeEventSubscriptionUpdated:
		return s.applySubscriptionUpdated(ctx, q, rawObj)
	case stripeEventSubscriptionDeleted:
		return s.applySubscriptionDeleted(ctx, q, rawObj)
	case stripeEventInvoicePaymentFailed:
		return s.applyInvoicePaymentFailed(ctx, q, rawObj)
	default:
		return "", nil
	}
}

func (s *BillingService) applyCheckoutCompleted(
	ctx context.Context,
	q billingsqlc.Querier,
	rawObj json.RawMessage,
) (string, error) {
	var obj stripeCheckoutObject
	if err := json.Unmarshal(rawObj, &obj); err != nil {
		return "", validationError("invalid checkout session webhook payload")
	}

	rawOrgID := strings.TrimSpace(obj.ClientReferenceID)
	if rawOrgID == "" {
		rawOrgID = strings.TrimSpace(obj.Metadata["org_id"])
	}
	orgUUID, err := parseUUID("org_id", rawOrgID)
	if err != nil {
		return "", err
	}

	planID := strings.TrimSpace(obj.Metadata["plan_id"])
	if planID == "" {
		return "", validationError("checkout session metadata.plan_id is required")
	}
	if _, err := q.GetPlanByID(ctx, planID); err != nil {
		if db.IsNotFound(err) {
			return "", validationError(fmt.Sprintf("unknown plan %q", planID))
		}

		return "", fmt.Errorf("lookup plan %q: %w", planID, err)
	}

	subID := strings.TrimSpace(obj.Subscription)
	customerID := strings.TrimSpace(obj.Customer)

	existing, err := q.GetSubscriptionWithPlanByOrg(ctx, orgUUID)
	hasExisting := err == nil
	if err != nil && !db.IsNotFound(err) {
		return "", fmt.Errorf("lookup subscription for org %s: %w", formatUUID(orgUUID), err)
	}

	params := billingsqlc.UpsertSubscriptionParams{
		OrgID:                orgUUID,
		StripeCustomerID:     nullStringFromTrimmed(customerID),
		StripeSubscriptionID: nullStringFromTrimmed(subID),
		PlanID:               planID,
		Status:               billing.SubscriptionStatusActive,
	}

	if hasExisting && subID != "" && existing.StripeSubscriptionID.Valid && strings.TrimSpace(existing.StripeSubscriptionID.String) == subID {
		params.Status = existing.Status
		params.CurrentPeriodStart = existing.CurrentPeriodStart
		params.CurrentPeriodEnd = existing.CurrentPeriodEnd
		params.CancelAtPeriodEnd = existing.CancelAtPeriodEnd
	}

	if _, err := q.UpsertSubscription(ctx, params); err != nil {
		if db.IsUniqueViolation(err) {
			return "", conflictError("stripe customer or subscription is already linked to another organization")
		}

		return "", fmt.Errorf("upsert subscription from checkout: %w", err)
	}

	return formatUUID(orgUUID), nil
}

func (s *BillingService) applySubscriptionUpdated(
	ctx context.Context,
	q billingsqlc.Querier,
	rawObj json.RawMessage,
) (string, error) {
	var obj stripeSubscriptionObject
	if err := json.Unmarshal(rawObj, &obj); err != nil {
		return "", validationError("invalid subscription webhook payload")
	}

	subID := strings.TrimSpace(obj.ID)
	customerID := strings.TrimSpace(obj.Customer)

	existing, hasExisting, err := lookupExistingSubscription(ctx, q, subID, customerID)
	if err != nil {
		return "", err
	}

	orgUUID, resolved, err := resolveWebhookOrgUUID(obj.Metadata["org_id"], existing, hasExisting)
	if err != nil {
		return "", err
	}
	if !resolved {
		slog.WarnContext(ctx, "ignoring Stripe subscription update for unknown organization",
			slog.String("stripe_subscription_id", subID),
		)

		return "", nil
	}

	status := normalizeStripeSubscriptionStatus(obj.Status)

	if status == billing.SubscriptionStatusCanceled && isStaleSubscriptionEvent(existing, hasExisting, subID) {
		slog.InfoContext(ctx, "ignoring stale Stripe subscription cancellation update",
			slog.String("org_id", formatUUID(orgUUID)),
			slog.String("event_subscription_id", subID),
			slog.String("active_subscription_id", strings.TrimSpace(existing.StripeSubscriptionID.String)),
		)

		return "", nil
	}

	planID, err := resolveSubscriptionPlanID(ctx, q, obj, existing, hasExisting, status)
	if err != nil {
		return "", err
	}

	periodStart := obj.CurrentPeriodStart
	periodEnd := obj.CurrentPeriodEnd
	if len(obj.Items.Data) > 0 {
		if periodStart <= 0 {
			periodStart = obj.Items.Data[0].CurrentPeriodStart
		}
		if periodEnd <= 0 {
			periodEnd = obj.Items.Data[0].CurrentPeriodEnd
		}
	}

	if _, err := q.UpsertSubscription(ctx, billingsqlc.UpsertSubscriptionParams{
		OrgID:                orgUUID,
		StripeCustomerID:     nullStringFromTrimmed(customerID),
		StripeSubscriptionID: nullStringFromTrimmed(subID),
		PlanID:               planID,
		Status:               status,
		CurrentPeriodStart:   unixToTimestamptz(periodStart),
		CurrentPeriodEnd:     unixToTimestamptz(periodEnd),
		CancelAtPeriodEnd:    obj.CancelAtPeriodEnd,
	}); err != nil {
		if db.IsUniqueViolation(err) {
			return "", conflictError("stripe customer or subscription is already linked to another organization")
		}

		return "", fmt.Errorf("upsert subscription from update: %w", err)
	}

	return formatUUID(orgUUID), nil
}

func (s *BillingService) applySubscriptionDeleted(
	ctx context.Context,
	q billingsqlc.Querier,
	rawObj json.RawMessage,
) (string, error) {
	var obj stripeSubscriptionObject
	if err := json.Unmarshal(rawObj, &obj); err != nil {
		return "", validationError("invalid subscription webhook payload")
	}

	subID := strings.TrimSpace(obj.ID)
	customerID := strings.TrimSpace(obj.Customer)

	existing, hasExisting, err := lookupExistingSubscription(ctx, q, subID, customerID)
	if err != nil {
		return "", err
	}

	if isStaleSubscriptionEvent(existing, hasExisting, subID) {
		slog.InfoContext(ctx, "ignoring stale Stripe subscription deletion",
			slog.String("org_id", formatUUID(existing.OrgID)),
			slog.String("event_subscription_id", subID),
			slog.String("active_subscription_id", strings.TrimSpace(existing.StripeSubscriptionID.String)),
		)

		return "", nil
	}

	orgUUID, resolved, err := resolveWebhookOrgUUID(obj.Metadata["org_id"], existing, hasExisting)
	if err != nil {
		return "", err
	}
	if !resolved {
		return "", nil
	}

	if _, err := q.CancelSubscriptionByOrg(ctx, orgUUID); err != nil {
		if db.IsNotFound(err) {
			return "", nil
		}

		return "", fmt.Errorf("cancel subscription for org %s: %w", formatUUID(orgUUID), err)
	}

	return formatUUID(orgUUID), nil
}

func (s *BillingService) applyInvoicePaymentFailed(
	ctx context.Context,
	q billingsqlc.Querier,
	rawObj json.RawMessage,
) (string, error) {
	var obj stripeInvoiceObject
	if err := json.Unmarshal(rawObj, &obj); err != nil {
		return "", validationError("invalid invoice webhook payload")
	}

	subID := strings.TrimSpace(obj.Subscription)
	if subID == "" {
		subID = strings.TrimSpace(obj.Parent.SubscriptionDetails.Subscription)
	}
	customerID := strings.TrimSpace(obj.Customer)

	if subID != "" {
		orgUUID, err := q.MarkSubscriptionPastDueByStripeSubscriptionID(ctx, null.StringFrom(subID))
		if err == nil {
			return formatUUID(orgUUID), nil
		}
		if !db.IsNotFound(err) {
			return "", fmt.Errorf("mark subscription past due by subscription id: %w", err)
		}

		// Never fall back to customer_id when the invoice references a specific
		// subscription ID, or a stale invoice for a replaced subscription could
		// mark a newer active subscription past_due.
		return "", nil
	}

	if customerID != "" {
		orgUUID, err := q.MarkSubscriptionPastDueByStripeCustomerID(ctx, null.StringFrom(customerID))
		if err == nil {
			return formatUUID(orgUUID), nil
		}
		if !db.IsNotFound(err) {
			return "", fmt.Errorf("mark subscription past due by customer id: %w", err)
		}
	}

	return "", nil
}

func (s *BillingService) loadSubscriptionAndPeriod(ctx context.Context, orgUUID pgtype.UUID) (Subscription, time.Time, time.Time, error) {
	now := s.now().UTC()
	row, err := s.repo.GetSubscriptionWithPlanByOrg(ctx, orgUUID)
	if err == nil && row.Status != billing.SubscriptionStatusCanceled {
		sub := subscriptionFromJoinedRow(row)
		var subStart, subEnd time.Time
		if row.CurrentPeriodStart.Valid {
			subStart = row.CurrentPeriodStart.Time.UTC()
		}
		if row.CurrentPeriodEnd.Valid {
			subEnd = row.CurrentPeriodEnd.Time.UTC()
		}
		start, end := billing.Period(now, subStart, subEnd)

		return sub, start, end, nil
	}
	if err != nil && !db.IsNotFound(err) {
		return Subscription{}, time.Time{}, time.Time{}, fmt.Errorf("get subscription for org %s: %w", formatUUID(orgUUID), err)
	}

	freePlan, err := s.repo.GetPlanByID(ctx, billing.PlanIDFree)
	if err != nil {
		return Subscription{}, time.Time{}, time.Time{}, fmt.Errorf("get free plan: %w", err)
	}

	start, end := billing.CurrentMonthPeriod(now)

	return Subscription{
		OrgID:              formatUUID(orgUUID),
		PlanID:             freePlan.ID,
		Status:             billing.SubscriptionStatusActive,
		CurrentPeriodStart: new(start),
		CurrentPeriodEnd:   new(end),
		Plan:               planFromRow(freePlan),
	}, start, end, nil
}

func (s *BillingService) publishQuotaInvalidated(ctx context.Context, orgID string) {
	if s.bus == nil {
		return
	}

	env, err := events.NewEnvelope(ctx, orgID)
	if err != nil {
		slog.WarnContext(ctx, "failed to create quota invalidation envelope",
			slog.String("org_id", orgID),
			slog.Any("error", err),
		)

		return
	}
	env.OccurredAt = s.now().UTC()

	payload := events.AuthInvalidatedEvent{
		Envelope: env,
		Kind:     authInvalidationKindQuota,
	}

	msg, err := events.MarshalMessage(ctx, events.SubjectAuthInvalidated, env, payload)
	if err != nil {
		slog.WarnContext(ctx, "failed to marshal quota invalidation event",
			slog.String("org_id", orgID),
			slog.Any("error", err),
		)

		return
	}

	if err := s.bus.Publish(ctx, events.SubjectAuthInvalidated, msg); err != nil {
		slog.WarnContext(ctx, "failed to publish quota invalidation event",
			slog.String("org_id", orgID),
			slog.Any("error", err),
		)
	}
}

func lookupExistingSubscription(
	ctx context.Context,
	q billingsqlc.Querier,
	subID, customerID string,
) (billingsqlc.Subscription, bool, error) {
	if subID != "" {
		sub, err := q.GetSubscriptionByStripeSubscriptionID(ctx, null.StringFrom(subID))
		if err == nil {
			return sub, true, nil
		}
		if !db.IsNotFound(err) {
			return billingsqlc.Subscription{}, false, fmt.Errorf("lookup subscription by stripe subscription id: %w", err)
		}
	}

	if customerID != "" {
		sub, err := q.GetSubscriptionByStripeCustomerID(ctx, null.StringFrom(customerID))
		if err == nil {
			return sub, true, nil
		}
		if !db.IsNotFound(err) {
			return billingsqlc.Subscription{}, false, fmt.Errorf("lookup subscription by stripe customer id: %w", err)
		}
	}

	return billingsqlc.Subscription{}, false, nil
}

func isStaleSubscriptionEvent(existing billingsqlc.Subscription, hasExisting bool, subID string) bool {
	if !hasExisting || subID == "" || !existing.StripeSubscriptionID.Valid {
		return false
	}
	currentSubID := strings.TrimSpace(existing.StripeSubscriptionID.String)

	return currentSubID != "" && currentSubID != subID
}

func resolveWebhookOrgUUID(
	metaOrgID string,
	existing billingsqlc.Subscription,
	hasExisting bool,
) (pgtype.UUID, bool, error) {
	if hasExisting && existing.OrgID.Valid {
		return existing.OrgID, true, nil
	}

	trimmed := strings.TrimSpace(metaOrgID)
	if trimmed == "" {
		return pgtype.UUID{}, false, nil
	}

	orgUUID, err := parseUUID("metadata.org_id", trimmed)
	if err != nil {
		return pgtype.UUID{}, false, err
	}

	return orgUUID, true, nil
}

func resolveSubscriptionPlanID(
	ctx context.Context,
	q billingsqlc.Querier,
	obj stripeSubscriptionObject,
	existing billingsqlc.Subscription,
	hasExisting bool,
	normalizedStatus string,
) (string, error) {
	if normalizedStatus == billing.SubscriptionStatusCanceled {
		return billing.PlanIDFree, nil
	}

	if len(obj.Items.Data) > 0 {
		if priceID := strings.TrimSpace(obj.Items.Data[0].Price.ID); priceID != "" {
			plan, err := q.GetPlanByStripePriceID(ctx, null.StringFrom(priceID))
			if err == nil {
				return plan.ID, nil
			}
			if !db.IsNotFound(err) {
				return "", fmt.Errorf("lookup plan by stripe price id %q: %w", priceID, err)
			}
		}
	}

	if metaPlanID := strings.TrimSpace(obj.Metadata["plan_id"]); metaPlanID != "" {
		plan, err := q.GetPlanByID(ctx, metaPlanID)
		if err == nil {
			return plan.ID, nil
		}
		if !db.IsNotFound(err) {
			return "", fmt.Errorf("lookup plan %q: %w", metaPlanID, err)
		}
	}

	if hasExisting && strings.TrimSpace(existing.PlanID) != "" {
		return existing.PlanID, nil
	}

	return "", validationError("unable to resolve plan_id for Stripe subscription update")
}

func normalizeStripeSubscriptionStatus(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "active":
		return billing.SubscriptionStatusActive
	case "trialing":
		return billing.SubscriptionStatusTrialing
	case "canceled", "incomplete_expired":
		return billing.SubscriptionStatusCanceled
	default:
		// Map past_due, unpaid, incomplete, and paused to past_due to satisfy
		// the schema constraint without granting active access on unpaid invoices.
		return billing.SubscriptionStatusPastDue
	}
}

func validateBillingRedirectURL(field, raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", validationError(fmt.Sprintf("%s is required", field))
	}
	if strings.ContainsAny(trimmed, "\r\n") {
		return "", validationError(fmt.Sprintf("%s must not contain line breaks", field))
	}

	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" {
		return "", validationError(fmt.Sprintf("%s must be a valid URL", field))
	}

	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", validationError(fmt.Sprintf("%s must use http or https", field))
	}
	if parsed.User != nil {
		return "", validationError(fmt.Sprintf("%s must not contain user credentials", field))
	}

	return trimmed, nil
}

func planFromRow(row billingsqlc.Plan) Plan {
	return Plan{
		ID:                 row.ID,
		Name:               row.Name,
		StripePriceID:      nullStringToPtr(row.StripePriceID),
		MonthlyActionLimit: row.MonthlyActionLimit,
		RetentionDays:      row.RetentionDays,
		MaxMembers:         row.MaxMembers,
		AllowApprovals:     row.AllowApprovals,
		AllowSSO:           row.AllowSso,
		CreatedAt:          timestampToTime(row.CreatedAt),
	}
}

func subscriptionFromJoinedRow(row billingsqlc.GetSubscriptionWithPlanByOrgRow) Subscription {
	return Subscription{
		OrgID:                formatUUID(row.OrgID),
		StripeCustomerID:     nullStringToPtr(row.StripeCustomerID),
		StripeSubscriptionID: nullStringToPtr(row.StripeSubscriptionID),
		PlanID:               row.PlanID,
		Status:               row.Status,
		CurrentPeriodStart:   timestampToTimePtr(row.CurrentPeriodStart),
		CurrentPeriodEnd:     timestampToTimePtr(row.CurrentPeriodEnd),
		CancelAtPeriodEnd:    row.CancelAtPeriodEnd,
		UpdatedAt:            timestampToTime(row.UpdatedAt),
		Plan: Plan{
			ID:                 row.PlanID,
			Name:               row.PlanName,
			StripePriceID:      nullStringToPtr(row.PlanStripePriceID),
			MonthlyActionLimit: row.PlanMonthlyActionLimit,
			RetentionDays:      row.PlanRetentionDays,
			MaxMembers:         row.PlanMaxMembers,
			AllowApprovals:     row.PlanAllowApprovals,
			AllowSSO:           row.PlanAllowSso,
			CreatedAt:          timestampToTime(row.PlanCreatedAt),
		},
	}
}

func nullStringFromTrimmed(raw string) null.String {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return null.String{}
	}

	return null.StringFrom(trimmed)
}

func nullStringToPtr(s null.String) *string {
	if !s.Valid {
		return nil
	}

	return new(s.String)
}

func unixToTimestamptz(sec int64) pgtype.Timestamptz {
	if sec <= 0 {
		return pgtype.Timestamptz{}
	}

	return pgtype.Timestamptz{
		Time:  time.Unix(sec, 0).UTC(),
		Valid: true,
	}
}

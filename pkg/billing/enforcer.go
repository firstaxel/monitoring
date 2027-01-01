package billing

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/firstaxel/monitoring/pkg/apperr"
	"github.com/firstaxel/monitoring/pkg/db"
	billingsqlc "github.com/firstaxel/monitoring/pkg/db/billing/sqlc"
	"github.com/firstaxel/monitoring/pkg/events"
)

// Plan, subscription status, and usage metric constants stored in billing_db.
const (
	PlanIDFree = "free"

	SubscriptionStatusActive   = "active"
	SubscriptionStatusTrialing = "trialing"
	SubscriptionStatusPastDue  = "past_due"
	SubscriptionStatusCanceled = "canceled"

	MetricActionsIntercepted = "actions_intercepted"
	MetricSnapshotBytes      = "snapshot_bytes"
)

const (
	quotaWarningThreshold80  = 80
	quotaWarningThreshold100 = 100
	maxWarnedEntries         = 4096
)

// QuotaEnforcer defines organization plan-limit checks invoked before new
// runs start or new members are added, plus snapshot retention lookup.
// Implementations must never block action recording or rollbacks.
type QuotaEnforcer interface {
	CheckStartRun(ctx context.Context, orgID string) error
	CheckAddMember(ctx context.Context, orgID string) error
	RetentionDays(ctx context.Context, orgID string) (int, error)
}

// MemberCounter returns the active member count for an organization without
// coupling pkg/billing to auth_db.
type MemberCounter interface {
	CountMembers(ctx context.Context, orgID string) (int64, error)
}

// MemberCounterFunc adapts a function to MemberCounter.
type MemberCounterFunc func(ctx context.Context, orgID string) (int64, error)

// CountMembers calls f(ctx, orgID).
func (f MemberCounterFunc) CountMembers(ctx context.Context, orgID string) (int64, error) {
	return f(ctx, orgID)
}

// QuotaRepository defines the billing_db read queries required by
// StripeQuotaEnforcer. *billingdb.DB satisfies this interface.
type QuotaRepository interface {
	GetPlanByID(ctx context.Context, id string) (billingsqlc.Plan, error)
	GetSubscriptionWithPlanByOrg(ctx context.Context, orgID pgtype.UUID) (billingsqlc.GetSubscriptionWithPlanByOrgRow, error)
	SumUsageMetricByOrgAndPeriod(ctx context.Context, arg billingsqlc.SumUsageMetricByOrgAndPeriodParams) (int64, error)
}

// NoopQuotaEnforcer allows unlimited runs and members when billing is disabled
// (BILLING_ENABLED=false), returning the configured default retention days.
type NoopQuotaEnforcer struct {
	defaultRetentionDays int
}

var (
	_ QuotaEnforcer = NoopQuotaEnforcer{}
	_ QuotaEnforcer = (*NoopQuotaEnforcer)(nil)
)

// NewNoopQuotaEnforcer returns a NoopQuotaEnforcer with defaultRetentionDays
// (0 or negative means retain snapshots indefinitely).
func NewNoopQuotaEnforcer(defaultRetentionDays int) NoopQuotaEnforcer {
	return NoopQuotaEnforcer{defaultRetentionDays: max(defaultRetentionDays, 0)}
}

// CheckStartRun always permits starting a new run.
func (NoopQuotaEnforcer) CheckStartRun(context.Context, string) error {
	return nil
}

// CheckAddMember always permits adding a new member.
func (NoopQuotaEnforcer) CheckAddMember(context.Context, string) error {
	return nil
}

// RetentionDays returns the configured default retention days (0 = forever).
func (n NoopQuotaEnforcer) RetentionDays(context.Context, string) (int, error) {
	return max(n.defaultRetentionDays, 0), nil
}

// EnforcerOption configures optional collaborators on StripeQuotaEnforcer.
type EnforcerOption func(*StripeQuotaEnforcer)

// WithEventBus attaches the event bus used to emit QuotaWarningEvent notices.
func WithEventBus(bus events.Bus) EnforcerOption {
	return func(e *StripeQuotaEnforcer) {
		e.bus = bus
	}
}

// WithMemberCounter attaches the callback used by CheckAddMember to count
// existing members in auth_db.
func WithMemberCounter(counter MemberCounter) EnforcerOption {
	return func(e *StripeQuotaEnforcer) {
		e.memberCounter = counter
	}
}

// WithEnforcerClock overrides the clock used for billing periods and event timestamps.
func WithEnforcerClock(now func() time.Time) EnforcerOption {
	return func(e *StripeQuotaEnforcer) {
		if now != nil {
			e.now = now
		}
	}
}

// StripeQuotaEnforcer enforces plan limits backed by billing_db.
// CheckStartRun gates only new run creation and emits QuotaWarningEvent
// notifications at 80% and 100% monthly action usage; it never blocks
// RecordAction or rollback operations.
type StripeQuotaEnforcer struct {
	repo          QuotaRepository
	bus           events.Bus
	memberCounter MemberCounter
	now           func() time.Time

	warnMu sync.Mutex
	warned map[string]struct{}
}

var _ QuotaEnforcer = (*StripeQuotaEnforcer)(nil)

// NewStripeQuotaEnforcer creates a StripeQuotaEnforcer backed by repo.
func NewStripeQuotaEnforcer(repo QuotaRepository, opts ...EnforcerOption) (*StripeQuotaEnforcer, error) {
	if repo == nil {
		return nil, errors.New("billing: quota repository is required")
	}

	e := &StripeQuotaEnforcer{
		repo:   repo,
		now:    time.Now,
		warned: make(map[string]struct{}),
	}
	for _, opt := range opts {
		opt(e)
	}

	return e, nil
}

type effectivePlan struct {
	planID             string
	monthlyActionLimit int64
	retentionDays      int32
	maxMembers         int32
	periodStart        time.Time
	periodEnd          time.Time
}

// CheckStartRun verifies the organization has not exhausted its monthly
// action quota before starting a new monitored run. It emits QUOTA_WARNING
// events at 80% and 100% thresholds and returns HTTP 429 when over limit.
func (e *StripeQuotaEnforcer) CheckStartRun(ctx context.Context, orgID string) error {
	orgUUID, err := parseOrgUUID(orgID)
	if err != nil {
		return err
	}

	eff, err := e.resolveEffectivePlan(ctx, orgUUID)
	if err != nil {
		return err
	}

	if eff.monthlyActionLimit <= 0 {
		return nil
	}

	used, err := e.repo.SumUsageMetricByOrgAndPeriod(ctx, billingsqlc.SumUsageMetricByOrgAndPeriodParams{
		OrgID:       orgUUID,
		Metric:      MetricActionsIntercepted,
		PeriodStart: pgtype.Timestamptz{Time: eff.periodStart, Valid: true},
		PeriodEnd:   pgtype.Timestamptz{Time: eff.periodEnd, Valid: true},
	})
	if err != nil {
		return fmt.Errorf("billing: sum monthly actions for org %s: %w", orgUUID.String(), err)
	}

	limit := eff.monthlyActionLimit
	if used >= limit {
		e.emitQuotaWarning(ctx, orgUUID.String(), MetricActionsIntercepted, used, limit, quotaWarningThreshold100, eff.periodStart)

		return apperr.New(http.StatusTooManyRequests, "monthly action quota exceeded", nil)
	}

	if isAtLeastEightyPercent(used, limit) {
		e.emitQuotaWarning(ctx, orgUUID.String(), MetricActionsIntercepted, used, limit, quotaWarningThreshold80, eff.periodStart)
	}

	return nil
}

// CheckAddMember verifies the organization has remaining member capacity under
// its active plan. It fails closed if max_members is limited and no
// MemberCounter was configured.
func (e *StripeQuotaEnforcer) CheckAddMember(ctx context.Context, orgID string) error {
	orgUUID, err := parseOrgUUID(orgID)
	if err != nil {
		return err
	}

	eff, err := e.resolveEffectivePlan(ctx, orgUUID)
	if err != nil {
		return err
	}

	if eff.maxMembers <= 0 {
		return nil
	}

	if e.memberCounter == nil {
		return errors.New("billing: member counter is required to enforce max_members")
	}

	count, err := e.memberCounter.CountMembers(ctx, orgUUID.String())
	if err != nil {
		return fmt.Errorf("billing: count members for org %s: %w", orgUUID.String(), err)
	}

	if count >= int64(eff.maxMembers) {
		return apperr.New(http.StatusTooManyRequests, "organization member limit exceeded", nil)
	}

	return nil
}

// RetentionDays returns the snapshot retention window in days for orgID.
// A return value of 0 means snapshots are retained indefinitely.
func (e *StripeQuotaEnforcer) RetentionDays(ctx context.Context, orgID string) (int, error) {
	orgUUID, err := parseOrgUUID(orgID)
	if err != nil {
		return 0, err
	}

	eff, err := e.resolveEffectivePlan(ctx, orgUUID)
	if err != nil {
		return 0, err
	}

	return max(int(eff.retentionDays), 0), nil
}

func (e *StripeQuotaEnforcer) resolveEffectivePlan(ctx context.Context, orgUUID pgtype.UUID) (effectivePlan, error) {
	now := e.now().UTC()
	sub, err := e.repo.GetSubscriptionWithPlanByOrg(ctx, orgUUID)
	if err == nil && sub.Status != SubscriptionStatusCanceled {
		var subStart, subEnd time.Time
		if sub.CurrentPeriodStart.Valid {
			subStart = sub.CurrentPeriodStart.Time.UTC()
		}
		if sub.CurrentPeriodEnd.Valid {
			subEnd = sub.CurrentPeriodEnd.Time.UTC()
		}
		start, end := Period(now, subStart, subEnd)

		return effectivePlan{
			planID:             sub.PlanID,
			monthlyActionLimit: sub.PlanMonthlyActionLimit,
			retentionDays:      sub.PlanRetentionDays,
			maxMembers:         sub.PlanMaxMembers,
			periodStart:        start,
			periodEnd:          end,
		}, nil
	}
	if err != nil && !db.IsNotFound(err) {
		return effectivePlan{}, fmt.Errorf("billing: load subscription for org %s: %w", orgUUID.String(), err)
	}

	freePlan, err := e.repo.GetPlanByID(ctx, PlanIDFree)
	if err != nil {
		return effectivePlan{}, fmt.Errorf("billing: load free plan: %w", err)
	}

	start, end := CurrentMonthPeriod(now)

	return effectivePlan{
		planID:             freePlan.ID,
		monthlyActionLimit: freePlan.MonthlyActionLimit,
		retentionDays:      freePlan.RetentionDays,
		maxMembers:         freePlan.MaxMembers,
		periodStart:        start,
		periodEnd:          end,
	}, nil
}

func (e *StripeQuotaEnforcer) emitQuotaWarning(
	ctx context.Context,
	orgID, metric string,
	current, limit int64,
	threshold int,
	periodStart time.Time,
) {
	if e.bus == nil {
		return
	}

	periodUTC := periodStart.UTC()
	dedupKey := fmt.Sprintf("%s:%s:%s:%d", orgID, periodUTC.Format(time.RFC3339), metric, threshold)
	if !e.markWarned(dedupKey) {
		return
	}

	eventID := deterministicQuotaEventID(dedupKey)
	percent := max(threshold, min(int(math.Floor(float64(current)*100.0/float64(limit))), math.MaxInt32))

	env, err := events.NewEnvelope(ctx, orgID)
	if err != nil {
		e.unmarkWarned(dedupKey)
		slog.WarnContext(ctx, "failed to create quota warning envelope",
			slog.String("org_id", orgID),
			slog.String("metric", metric),
			slog.Int("threshold", threshold),
			slog.Any("error", err),
		)

		return
	}
	env.EventID = eventID
	env.OccurredAt = e.now().UTC()

	payload := events.QuotaWarningEvent{
		Envelope:    env,
		Metric:      metric,
		Current:     current,
		Limit:       limit,
		Percent:     percent,
		PeriodStart: periodUTC,
	}

	msg, err := events.MarshalMessage(ctx, events.SubjectQuotaWarning, env, payload)
	if err != nil {
		e.unmarkWarned(dedupKey)
		slog.WarnContext(ctx, "failed to marshal quota warning event",
			slog.String("org_id", orgID),
			slog.String("metric", metric),
			slog.Int("threshold", threshold),
			slog.Any("error", err),
		)

		return
	}

	if err := e.bus.Publish(ctx, events.SubjectQuotaWarning, msg); err != nil {
		e.unmarkWarned(dedupKey)
		slog.WarnContext(ctx, "failed to publish quota warning event",
			slog.String("org_id", orgID),
			slog.String("metric", metric),
			slog.Int("threshold", threshold),
			slog.Any("error", err),
		)
	}
}

func (e *StripeQuotaEnforcer) markWarned(key string) bool {
	e.warnMu.Lock()
	defer e.warnMu.Unlock()

	if _, exists := e.warned[key]; exists {
		return false
	}
	if len(e.warned) >= maxWarnedEntries {
		clear(e.warned)
	}
	e.warned[key] = struct{}{}

	return true
}

func (e *StripeQuotaEnforcer) unmarkWarned(key string) {
	e.warnMu.Lock()
	defer e.warnMu.Unlock()

	delete(e.warned, key)
}

func deterministicQuotaEventID(key string) string {
	sum := sha256.Sum256([]byte("agent-undo:quota-warning:" + key))
	// Format as RFC 4122 version 5, variant 10xx so notification_db parses it as UUID.
	sum[6] = (sum[6] & 0x0f) | 0x50
	sum[8] = (sum[8] & 0x3f) | 0x80

	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		sum[0:4],
		sum[4:6],
		sum[6:8],
		sum[8:10],
		sum[10:16],
	)
}

func parseOrgUUID(raw string) (pgtype.UUID, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return pgtype.UUID{}, apperr.New(http.StatusBadRequest, "org_id is required", apperr.ErrValidation)
	}

	var id pgtype.UUID
	if err := id.Scan(trimmed); err != nil || !id.Valid {
		return pgtype.UUID{}, apperr.New(http.StatusBadRequest, fmt.Sprintf("invalid org_id %q", raw), apperr.ErrValidation)
	}

	return id, nil
}

// Period returns the active subscription billing window when both subStart and
// subEnd are valid and ordered, falling back to the UTC calendar month
// containing now.
func Period(now, subStart, subEnd time.Time) (start, end time.Time) {
	if !subStart.IsZero() && !subEnd.IsZero() && subEnd.After(subStart) {
		return subStart.UTC(), subEnd.UTC()
	}

	return CurrentMonthPeriod(now)
}

// CurrentMonthPeriod returns the half-open UTC calendar month [start, end)
// containing now.
func CurrentMonthPeriod(now time.Time) (start, end time.Time) {
	utc := now.UTC()
	start = time.Date(utc.Year(), utc.Month(), 1, 0, 0, 0, 0, time.UTC)
	end = start.AddDate(0, 1, 0)

	return start, end
}

// TruncateHourUTC truncates t to the start of its UTC hour bucket.
func TruncateHourUTC(t time.Time) time.Time {
	return t.UTC().Truncate(time.Hour)
}

func isAtLeastEightyPercent(used, limit int64) bool {
	if limit <= 0 {
		return false
	}
	// Exact ceil(4*limit/5) without float rounding or int64 multiplication overflow.
	threshold := (limit/5)*4 + ((limit%5)*4+4)/5

	return used >= threshold
}

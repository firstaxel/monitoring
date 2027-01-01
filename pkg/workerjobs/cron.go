package workerjobs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/firstaxel/monitoring/pkg/billing"
	journalsqlc "github.com/firstaxel/monitoring/pkg/db/journal/sqlc"
	"github.com/firstaxel/monitoring/pkg/service"
)

// Default intervals for scheduled background worker jobs.
const (
	DefaultRetentionInterval    = time.Hour
	DefaultStripeReportInterval = 15 * time.Minute
	DefaultAuthCleanupInterval  = 24 * time.Hour
)

// Distinct 64-bit PostgreSQL advisory lock keys for scheduled worker jobs.
// Kept disjoint from rollback, auth bootstrap, org member, and billing flush keys.
const (
	lockKeyRetentionPruner     int64 = 0x776b725f_72657470 // "wkr_retp"
	lockKeyStripeUsageReporter int64 = 0x776b725f_73747270 // "wkr_strp"
	lockKeyAuthSessionCleaner  int64 = 0x776b725f_61757468 // "wkr_auth"
)

// AdvisoryLocker acquires non-blocking distributed locks guarding scheduled
// jobs so only one worker replica executes each tick. *journaldb.DB,
// *billingdb.DB, and *authdb.DB satisfy this interface.
type AdvisoryLocker interface {
	TryAdvisoryLock(ctx context.Context, key int64) (unlock func() error, locked bool, err error)
}

// RetentionStore lists tenants with unpruned action snapshots and clears
// expired snapshot payloads while leaving audit rows intact. *journaldb.DB and
// *sqlite.JournalRepo satisfy this interface.
type RetentionStore interface {
	AdvisoryLocker
	ListTenantIDsWithUnprunedSnapshots(ctx context.Context) ([]pgtype.UUID, error)
	PruneExpiredActionSnapshots(ctx context.Context, arg journalsqlc.PruneExpiredActionSnapshotsParams) (int64, error)
}

// UsageFlusher reports finalized hourly usage buckets to Stripe.
// *service.BillingService satisfies this interface.
type UsageFlusher interface {
	FlushUnsyncedUsage(ctx context.Context) (service.FlushUsageResult, error)
}

// AuthCleaner removes expired auth sessions, invitations, email verification
// tokens, and device authorization codes. *authdb.DB satisfies this interface.
type AuthCleaner interface {
	AdvisoryLocker
	DeleteExpiredSessions(ctx context.Context) (int64, error)
	DeleteExpiredOrAcceptedInvitations(ctx context.Context) (int64, error)
	DeleteExpiredEmailVerificationTokens(ctx context.Context) (int64, error)
	DeleteExpiredDeviceAuthCodes(ctx context.Context) (int64, error)
}

// SchedulerConfig configures the periodic background jobs executed by
// Scheduler. Leaving a job's backing store or flusher nil disables that job.
type SchedulerConfig struct {
	RetentionStore       RetentionStore
	RetentionLookup      billing.QuotaEnforcer
	DefaultRetentionDays int
	RetentionInterval    time.Duration

	// BillingLocker optionally guards RunStripeUsageReport with an advisory lock.
	// Leave nil when UsageFlusher already acquires its own advisory lock
	// (such as *service.BillingService.FlushUnsyncedUsage) to avoid pinning two
	// database connections simultaneously.
	BillingLocker        AdvisoryLocker
	UsageFlusher         UsageFlusher
	StripeReportInterval time.Duration

	AuthCleaner         AuthCleaner
	AuthCleanupInterval time.Duration

	Clock func() time.Time
}

// Scheduler runs advisory-locked periodic background jobs until its context is
// canceled and waits for any in-flight job tick to finish before returning.
type Scheduler struct {
	retentionStore       RetentionStore
	retentionLookup      billing.QuotaEnforcer
	retentionInterval    time.Duration
	billingLocker        AdvisoryLocker
	usageFlusher         UsageFlusher
	stripeReportInterval time.Duration
	authCleaner          AuthCleaner
	authCleanupInterval  time.Duration
	now                  func() time.Time
}

// NewScheduler validates cfg and returns a Scheduler ready to Run.
func NewScheduler(cfg SchedulerConfig) (*Scheduler, error) {
	retentionLookup := cfg.RetentionLookup
	if retentionLookup == nil {
		retentionLookup = billing.NewNoopQuotaEnforcer(cfg.DefaultRetentionDays)
	}

	retentionInterval := cfg.RetentionInterval
	if retentionInterval <= 0 {
		retentionInterval = DefaultRetentionInterval
	}

	stripeReportInterval := cfg.StripeReportInterval
	if stripeReportInterval <= 0 {
		stripeReportInterval = DefaultStripeReportInterval
	}

	authCleanupInterval := cfg.AuthCleanupInterval
	if authCleanupInterval <= 0 {
		authCleanupInterval = DefaultAuthCleanupInterval
	}

	nowFn := cfg.Clock
	if nowFn == nil {
		nowFn = time.Now
	}

	return &Scheduler{
		retentionStore:       cfg.RetentionStore,
		retentionLookup:      retentionLookup,
		retentionInterval:    retentionInterval,
		billingLocker:        cfg.BillingLocker,
		usageFlusher:         cfg.UsageFlusher,
		stripeReportInterval: stripeReportInterval,
		authCleaner:          cfg.AuthCleaner,
		authCleanupInterval:  authCleanupInterval,
		now:                  nowFn,
	}, nil
}

// EnabledJobs returns the names of the scheduled jobs enabled on s.
func (s *Scheduler) EnabledJobs() []string {
	var jobs []string
	if s.retentionStore != nil {
		jobs = append(jobs, "retention_pruner")
	}
	if s.usageFlusher != nil {
		jobs = append(jobs, "stripe_usage_reporter")
	}
	if s.authCleaner != nil {
		jobs = append(jobs, "auth_session_cleaner")
	}

	return jobs
}

// Run starts every enabled scheduled job loop and blocks until ctx is canceled
// and all in-flight ticks have returned.
func (s *Scheduler) Run(ctx context.Context) {
	var wg sync.WaitGroup

	if s.retentionStore != nil {
		wg.Go(func() {
			s.runJobLoop(ctx, "retention_pruner", s.retentionInterval, s.RunRetentionPrune)
		})
	}

	if s.usageFlusher != nil {
		wg.Go(func() {
			s.runJobLoop(ctx, "stripe_usage_reporter", s.stripeReportInterval, s.RunStripeUsageReport)
		})
	}

	if s.authCleaner != nil {
		wg.Go(func() {
			s.runJobLoop(ctx, "auth_session_cleaner", s.authCleanupInterval, s.RunAuthCleanup)
		})
	}

	wg.Wait()
}

func (s *Scheduler) runJobLoop(ctx context.Context, name string, interval time.Duration, fn func(context.Context) error) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := fn(ctx); err != nil && ctx.Err() == nil {
				slog.ErrorContext(ctx, "scheduled job failed",
					slog.String("job", name),
					slog.Any("error", err),
				)
			}
		}
	}
}

// RunRetentionPrune acquires the retention pruner advisory lock, resolves each
// tenant's retention window (skipping values <= 0), and clears expired action
// snapshot payloads while keeping audit rows intact.
func (s *Scheduler) RunRetentionPrune(ctx context.Context) error {
	if s.retentionStore == nil {
		return nil
	}

	return withAdvisoryLock(ctx, "retention_pruner", s.retentionStore, lockKeyRetentionPruner, func(lockCtx context.Context) error {
		tenants, err := s.retentionStore.ListTenantIDsWithUnprunedSnapshots(lockCtx)
		if err != nil {
			return fmt.Errorf("list tenants with unpruned snapshots: %w", err)
		}

		var (
			tenantsPruned int
			rowsPruned    int64
			errs          []error
		)

		now := s.now().UTC()
		for _, tenantID := range tenants {
			if ctxErr := lockCtx.Err(); ctxErr != nil {
				return ctxErr
			}
			if !tenantID.Valid {
				slog.WarnContext(lockCtx, "skipping invalid tenant id during retention prune")
				continue
			}

			orgID := tenantID.String()
			days, err := s.retentionLookup.RetentionDays(lockCtx, orgID)
			if err != nil {
				errs = append(errs, fmt.Errorf("resolve retention days for org %s: %w", orgID, err))
				slog.WarnContext(lockCtx, "failed to resolve retention days for org",
					slog.String("org_id", orgID),
					slog.Any("error", err),
				)

				continue
			}
			if days <= 0 {
				continue
			}

			cutoff := now.AddDate(0, 0, -days)
			pruned, err := s.retentionStore.PruneExpiredActionSnapshots(lockCtx, journalsqlc.PruneExpiredActionSnapshotsParams{
				TenantID:  tenantID,
				CreatedAt: pgtype.Timestamptz{Time: cutoff, Valid: true},
			})
			if err != nil {
				errs = append(errs, fmt.Errorf("prune snapshots for org %s: %w", orgID, err))
				slog.WarnContext(lockCtx, "failed to prune expired action snapshots for org",
					slog.String("org_id", orgID),
					slog.Int("retention_days", days),
					slog.Any("error", err),
				)

				continue
			}

			if pruned > 0 {
				tenantsPruned++
				rowsPruned += pruned
			}
		}

		slog.InfoContext(lockCtx, "completed snapshot retention prune",
			slog.Int("tenants_checked", len(tenants)),
			slog.Int("tenants_pruned", tenantsPruned),
			slog.Int64("rows_pruned", rowsPruned),
		)

		return errors.Join(errs...)
	})
}

// RunStripeUsageReport flushes finalized hourly usage buckets to Stripe,
// acquiring the Stripe usage reporter advisory lock when BillingLocker is set.
func (s *Scheduler) RunStripeUsageReport(ctx context.Context) error {
	if s.usageFlusher == nil {
		return nil
	}

	runFlush := func(runCtx context.Context) error {
		res, err := s.usageFlusher.FlushUnsyncedUsage(runCtx)
		slog.InfoContext(runCtx, "completed Stripe usage report",
			slog.Int("flushed", res.Flushed),
			slog.Int("skipped", res.Skipped),
			slog.Int("failed", res.Failed),
		)

		return err
	}

	if s.billingLocker != nil {
		return withAdvisoryLock(ctx, "stripe_usage_reporter", s.billingLocker, lockKeyStripeUsageReporter, runFlush)
	}

	return runFlush(ctx)
}

// RunAuthCleanup acquires the auth session cleaner advisory lock and deletes
// expired sessions, expired or accepted invitations, expired email
// verification tokens, and expired device authorization codes.
func (s *Scheduler) RunAuthCleanup(ctx context.Context) error {
	if s.authCleaner == nil {
		return nil
	}

	return withAdvisoryLock(ctx, "auth_session_cleaner", s.authCleaner, lockKeyAuthSessionCleaner, func(lockCtx context.Context) error {
		var (
			sessionsDeleted        int64
			invitationsDeleted     int64
			tokensDeleted          int64
			deviceAuthCodesDeleted int64
			errs                   []error
		)

		if n, err := s.authCleaner.DeleteExpiredSessions(lockCtx); err != nil {
			errs = append(errs, fmt.Errorf("delete expired sessions: %w", err))
		} else {
			sessionsDeleted = n
		}

		if n, err := s.authCleaner.DeleteExpiredOrAcceptedInvitations(lockCtx); err != nil {
			errs = append(errs, fmt.Errorf("delete expired or accepted invitations: %w", err))
		} else {
			invitationsDeleted = n
		}

		if n, err := s.authCleaner.DeleteExpiredEmailVerificationTokens(lockCtx); err != nil {
			errs = append(errs, fmt.Errorf("delete expired email verification tokens: %w", err))
		} else {
			tokensDeleted = n
		}

		if n, err := s.authCleaner.DeleteExpiredDeviceAuthCodes(lockCtx); err != nil {
			errs = append(errs, fmt.Errorf("delete expired device auth codes: %w", err))
		} else {
			deviceAuthCodesDeleted = n
		}

		slog.InfoContext(lockCtx, "completed auth cleanup",
			slog.Int64("sessions_deleted", sessionsDeleted),
			slog.Int64("invitations_deleted", invitationsDeleted),
			slog.Int64("verification_tokens_deleted", tokensDeleted),
			slog.Int64("device_auth_codes_deleted", deviceAuthCodesDeleted),
		)

		return errors.Join(errs...)
	})
}

func withAdvisoryLock(
	ctx context.Context,
	jobName string,
	locker AdvisoryLocker,
	key int64,
	fn func(context.Context) error,
) error {
	unlock, locked, err := locker.TryAdvisoryLock(ctx, key)
	if err != nil {
		return fmt.Errorf("acquire %s advisory lock: %w", jobName, err)
	}
	if !locked {
		slog.DebugContext(ctx, "skipping scheduled job because lock is held elsewhere",
			slog.String("job", jobName),
		)

		return nil
	}
	defer func() {
		if unlockErr := unlock(); unlockErr != nil {
			slog.WarnContext(ctx, "failed to release scheduled job advisory lock",
				slog.String("job", jobName),
				slog.Any("error", unlockErr),
			)
		}
	}()

	return fn(ctx)
}

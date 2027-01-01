package service

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"hash/fnv"
	"log/slog"
	"strings"
	"sync"
	"time"

	null "github.com/aarondl/null/v9"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/firstaxel/monitoring/pkg/adapter"
	"github.com/firstaxel/monitoring/pkg/db"
	journalsqlc "github.com/firstaxel/monitoring/pkg/db/journal/sqlc"
	"github.com/firstaxel/monitoring/pkg/events"
)

const (
	clientOnlyFilesystemAdapter = "filesystem"
	skipClientOnlyMessage       = "skipped client-local filesystem action on server; roll back locally with agent-undo rollback --server"
	defaultRollbackLeaseTTL     = 5 * time.Minute
	rollbackLeaseBusyRetry      = 10 * time.Second
	rollbackLeaseTokenBytes     = 32
	defaultRollbackStepErr      = "rollback step failed"
)

// BeginRemoteRollbackRequest contains the inputs for acquiring a remote
// rollback lease and fetching ordered rollback candidates.
type BeginRemoteRollbackRequest struct {
	TenantID  string
	RunID     string
	TargetSeq *int32
}

// BeginRemoteRollbackResult returns the rollback lease token, expiration,
// current run status, and ordered rollback candidates.
type BeginRemoteRollbackResult struct {
	LeaseToken     string
	RunID          string
	RunStatus      string
	Candidates     []Action
	LeaseExpiresAt time.Time
}

// ReportRemoteRollbackStepRequest records the outcome of a single rollback
// step executed on a remote CLI client holding an active rollback lease.
type ReportRemoteRollbackStepRequest struct {
	TenantID     string
	RunID        string
	LeaseToken   string
	ActionID     string
	Status       string
	ErrorMessage *string
}

// ReportRemoteRollbackStepResult returns the recorded step and refreshed lease expiry.
type ReportRemoteRollbackStepResult struct {
	Step           RollbackStepResult
	LeaseExpiresAt time.Time
}

// FinishRemoteRollbackRequest releases a remote rollback lease and finalizes
// the run status.
type FinishRemoteRollbackRequest struct {
	TenantID     string
	RunID        string
	LeaseToken   string
	Aborted      bool
	ErrorMessage *string
}

type rollbackLease struct {
	token           string
	tenantID        pgtype.UUID
	runID           pgtype.UUID
	initialStatus   string
	currentStatus   string
	targetSeq       *int32
	candidates      map[string]journalsqlc.Action
	reported        map[string]bool
	unlock          func() error
	expiresAt       time.Time
	timer           *time.Timer
	mu              sync.Mutex
	inFlight        bool
	closed          bool
	rolledBackCount int32
	skippedCount    int32
	failedCount     int32
	lastError       *string
}

// RollbackStepResult records the outcome of rolling back a single action.
type RollbackStepResult struct {
	ActionID     string
	SeqNum       int32
	ToolName     string
	AdapterName  string
	Status       string
	ErrorMessage *string
}

// RollbackResult summarizes the outcome of RollbackRun or RollbackToSeq.
type RollbackResult struct {
	RunID           string
	RunStatus       string
	RolledBackCount int32
	SkippedCount    int32
	Steps           []RollbackStepResult
	ErrorMessage    *string
}

// RollbackRun executes inverse plans in reverse sequence order for every
// reversible EXECUTED or ROLLBACK_FAILED action in runID.
func (s *JournalService) RollbackRun(ctx context.Context, tenantID, runID string) (RollbackResult, error) {
	return s.rollback(ctx, tenantID, runID, nil)
}

// RollbackToSeq executes inverse plans in reverse sequence order for every
// reversible EXECUTED or ROLLBACK_FAILED action in runID with seq_num > targetSeq.
func (s *JournalService) RollbackToSeq(ctx context.Context, tenantID, runID string, targetSeq int32) (RollbackResult, error) {
	if targetSeq < 0 {
		return RollbackResult{}, validationError("target_seq_num must not be negative")
	}

	return s.rollback(ctx, tenantID, runID, new(targetSeq))
}

func (s *JournalService) rollback(ctx context.Context, tenantID, runID string, targetSeq *int32) (RollbackResult, error) {
	tid, err := parseUUID("tenant_id", tenantID)
	if err != nil {
		return RollbackResult{}, err
	}

	rid, err := parseUUID("run_id", runID)
	if err != nil {
		return RollbackResult{}, err
	}

	runRow, err := s.repo.GetRun(ctx, journalsqlc.GetRunParams{
		ID:       rid,
		TenantID: tid,
	})
	if err != nil {
		if db.IsNotFound(err) {
			return RollbackResult{}, notFoundError("run not found")
		}

		return RollbackResult{}, fmt.Errorf("get run for rollback: %w", err)
	}

	canonicalRunID := formatUUID(rid)

	rollbackAdapters := s.adapters
	if s.policies != nil {
		engine, policyErr := s.resolvePolicyEngine(ctx, tenantID)
		if policyErr != nil {
			return RollbackResult{}, policyErr
		}

		rollbackAdapters = s.adapters.ForPolicy(engine.Config())
	}

	unlock, locked, err := s.repo.TryAdvisoryLock(ctx, rollbackLockKey(rid))
	if err != nil {
		return RollbackResult{}, fmt.Errorf("acquire rollback lock: %w", err)
	}

	if !locked {
		return RollbackResult{}, conflictError("rollback already in progress for this run")
	}

	defer func() {
		if unlockErr := unlock(); unlockErr != nil {
			slog.WarnContext(ctx, "failed to release rollback advisory lock",
				slog.String("run_id", canonicalRunID),
				slog.Any("error", unlockErr),
			)
		}
	}()

	candidates, err := s.listRollbackCandidates(ctx, rid, targetSeq)
	if err != nil {
		return RollbackResult{}, err
	}

	result := RollbackResult{
		RunID:     canonicalRunID,
		RunStatus: runRow.Status,
		Steps:     make([]RollbackStepResult, 0, len(candidates)),
	}

	if targetSeq != nil && len(candidates) == 0 {
		return result, nil
	}

	for _, candidate := range candidates {
		if ctxErr := ctx.Err(); ctxErr != nil {
			if result.RolledBackCount > 0 {
				saveCtx, cancel := persistContext(ctx)
				if updatedRunRow, updateErr := s.repo.UpdateRunStatus(saveCtx, journalsqlc.UpdateRunStatusParams{
					ID:       rid,
					Status:   RunStatusPartialRollback,
					TenantID: tid,
				}); updateErr == nil {
					s.publishRun(saveCtx, s.hydrateRun(saveCtx, updatedRunRow))
				} else {
					slog.WarnContext(saveCtx, "failed to mark canceled rollback run as partial",
						slog.String("run_id", canonicalRunID),
						slog.Any("error", updateErr),
					)
				}
				cancel()
			}

			return RollbackResult{}, fmt.Errorf("rollback canceled: %w", ctxErr)
		}

		actionID := formatUUID(candidate.ID)

		if !hasInversePlan(candidate.InversePlanJson) {
			s.recordRollbackMetric(RollbackStepSkippedNoInverse, candidate.AdapterName)
			result.SkippedCount++
			result.Steps = append(result.Steps, RollbackStepResult{
				ActionID:    actionID,
				SeqNum:      candidate.SeqNum,
				ToolName:    candidate.ToolName,
				AdapterName: candidate.AdapterName,
				Status:      RollbackStepSkippedNoInverse,
			})

			continue
		}

		if s.disableServerLocalAdapters.Load() && candidate.AdapterName == clientOnlyFilesystemAdapter {
			s.recordRollbackMetric(RollbackStepSkippedClientOnly, candidate.AdapterName)
			result.SkippedCount++
			result.Steps = append(result.Steps, RollbackStepResult{
				ActionID:     actionID,
				SeqNum:       candidate.SeqNum,
				ToolName:     candidate.ToolName,
				AdapterName:  candidate.AdapterName,
				Status:       RollbackStepSkippedClientOnly,
				ErrorMessage: new(skipClientOnlyMessage),
			})

			continue
		}

		var (
			connAdapter adapter.ConnectorAdapter
			ok          bool
		)
		if rollbackAdapters != nil {
			connAdapter, ok = rollbackAdapters.ByName(candidate.AdapterName)
		}
		if !ok || connAdapter == nil {
			errMsg := fmt.Sprintf("adapter %q is not registered", candidate.AdapterName)

			return s.recordRollbackFailure(ctx, tid, rid, candidate, targetSeq, errMsg, result)
		}

		adapterCtx := adapter.WithOrgID(ctx, formatUUID(tid))
		if execErr := connAdapter.ExecuteRollback(adapterCtx, candidate.InversePlanJson); execErr != nil {
			return s.recordRollbackFailure(ctx, tid, rid, candidate, targetSeq, execErr.Error(), result)
		}

		saveCtx, cancel := persistContext(ctx)
		updatedActionRow, markErr := s.repo.MarkActionRolledBack(saveCtx, candidate.ID)
		cancel()

		if markErr != nil {
			return RollbackResult{}, fmt.Errorf("mark action %s rolled back: %w", actionID, markErr)
		}

		s.recordRollbackMetric(RollbackStepRolledBack, candidate.AdapterName)
		result.RolledBackCount++
		result.Steps = append(result.Steps, RollbackStepResult{
			ActionID:    actionID,
			SeqNum:      candidate.SeqNum,
			ToolName:    candidate.ToolName,
			AdapterName: candidate.AdapterName,
			Status:      RollbackStepRolledBack,
		})

		s.publishAction(saveCtx, actionFromRow(updatedActionRow))
	}

	saveCtx, cancel := persistContext(ctx)
	defer cancel()

	finalStatus := RunStatusRolledBack

	if result.SkippedCount > 0 {
		finalStatus = RunStatusPartialRollback
	} else if targetSeq != nil {
		remaining, remErr := s.repo.ListRollbackCandidates(saveCtx, rid)
		if remErr != nil {
			return RollbackResult{}, fmt.Errorf("list remaining rollback candidates: %w", remErr)
		}

		if len(remaining) > 0 {
			finalStatus = RunStatusPartialRollback
		}
	}

	updatedRunRow, err := s.repo.UpdateRunStatus(saveCtx, journalsqlc.UpdateRunStatusParams{
		ID:       rid,
		Status:   finalStatus,
		TenantID: tid,
	})
	if err != nil {
		return RollbackResult{}, fmt.Errorf("update run status after rollback: %w", err)
	}

	result.RunStatus = updatedRunRow.Status
	s.publishRun(saveCtx, s.hydrateRun(saveCtx, updatedRunRow))
	s.publishRollbackEvent(
		saveCtx,
		formatUUID(tid),
		events.SubjectRollbackCompleted,
		result.RunID,
		result.RunStatus,
		int(result.RolledBackCount),
		0,
		int(result.SkippedCount),
		targetSeq,
		"",
	)

	slog.InfoContext(ctx, "rollback completed",
		slog.String("run_id", canonicalRunID),
		slog.String("run_status", result.RunStatus),
		slog.Int("rolled_back_count", int(result.RolledBackCount)),
		slog.Int("skipped_count", int(result.SkippedCount)),
	)

	return result, nil
}

func (s *JournalService) listRollbackCandidates(ctx context.Context, runID pgtype.UUID, targetSeq *int32) ([]journalsqlc.Action, error) {
	if targetSeq == nil {
		candidates, err := s.repo.ListRollbackCandidates(ctx, runID)
		if err != nil {
			return nil, fmt.Errorf("list rollback candidates: %w", err)
		}

		return candidates, nil
	}

	candidates, err := s.repo.ListRollbackCandidatesAfterSeq(ctx, journalsqlc.ListRollbackCandidatesAfterSeqParams{
		RunID:  runID,
		SeqNum: *targetSeq,
	})
	if err != nil {
		return nil, fmt.Errorf("list rollback candidates after seq %d: %w", *targetSeq, err)
	}

	return candidates, nil
}

func (s *JournalService) recordRollbackFailure(
	ctx context.Context,
	tenantID pgtype.UUID,
	runID pgtype.UUID,
	candidate journalsqlc.Action,
	targetSeq *int32,
	errMsg string,
	result RollbackResult,
) (RollbackResult, error) {
	actionID := formatUUID(candidate.ID)

	saveCtx, cancel := persistContext(ctx)
	defer cancel()

	failedActionRow, err := s.repo.MarkActionRollbackFailed(saveCtx, journalsqlc.MarkActionRollbackFailedParams{
		ID:           candidate.ID,
		ErrorMessage: null.StringFrom(errMsg),
	})
	if err != nil {
		return RollbackResult{}, fmt.Errorf("mark action %s rollback failed: %w", actionID, err)
	}

	updatedRunRow, err := s.repo.UpdateRunStatus(saveCtx, journalsqlc.UpdateRunStatusParams{
		ID:       runID,
		Status:   RunStatusPartialRollback,
		TenantID: tenantID,
	})
	if err != nil {
		return RollbackResult{}, fmt.Errorf("update run status to partial rollback: %w", err)
	}

	s.recordRollbackMetric(RollbackStepFailed, candidate.AdapterName)
	s.publishAction(saveCtx, actionFromRow(failedActionRow))
	s.publishRun(saveCtx, s.hydrateRun(saveCtx, updatedRunRow))

	slog.WarnContext(ctx, "rollback halted on action failure",
		slog.String("run_id", result.RunID),
		slog.String("action_id", actionID),
		slog.Int("seq_num", int(candidate.SeqNum)),
		slog.String("adapter_name", candidate.AdapterName),
		slog.String("error_message", errMsg),
	)

	result.RunStatus = updatedRunRow.Status
	result.ErrorMessage = new(errMsg)
	result.Steps = append(result.Steps, RollbackStepResult{
		ActionID:     actionID,
		SeqNum:       candidate.SeqNum,
		ToolName:     candidate.ToolName,
		AdapterName:  candidate.AdapterName,
		Status:       RollbackStepFailed,
		ErrorMessage: new(errMsg),
	})

	s.publishRollbackEvent(
		saveCtx,
		formatUUID(tenantID),
		events.SubjectRollbackFailed,
		result.RunID,
		result.RunStatus,
		int(result.RolledBackCount),
		1,
		int(result.SkippedCount),
		targetSeq,
		errMsg,
	)

	return result, nil
}

// BeginRemoteRollback acquires the run's rollback advisory lock, registers an
// inactivity-bounded rollback lease, and returns the ordered rollback
// candidates so a remote CLI client can execute local inverse plans. Quota is
// intentionally never checked here.
func (s *JournalService) BeginRemoteRollback(ctx context.Context, req BeginRemoteRollbackRequest) (BeginRemoteRollbackResult, error) {
	tid, err := parseUUID("tenant_id", req.TenantID)
	if err != nil {
		return BeginRemoteRollbackResult{}, err
	}

	rid, err := parseUUID("run_id", req.RunID)
	if err != nil {
		return BeginRemoteRollbackResult{}, err
	}

	if req.TargetSeq != nil && *req.TargetSeq < 0 {
		return BeginRemoteRollbackResult{}, validationError("target_seq_num must not be negative")
	}

	runRow, err := s.repo.GetRun(ctx, journalsqlc.GetRunParams{
		ID:       rid,
		TenantID: tid,
	})
	if err != nil {
		if db.IsNotFound(err) {
			return BeginRemoteRollbackResult{}, notFoundError("run not found")
		}

		return BeginRemoteRollbackResult{}, fmt.Errorf("get run for remote rollback: %w", err)
	}

	canonicalRunID := formatUUID(rid)

	unlock, locked, err := s.repo.TryAdvisoryLock(ctx, rollbackLockKey(rid))
	if err != nil {
		return BeginRemoteRollbackResult{}, fmt.Errorf("acquire rollback lock: %w", err)
	}

	if !locked {
		return BeginRemoteRollbackResult{}, conflictError("rollback already in progress for this run")
	}

	candidates, err := s.listRollbackCandidates(ctx, rid, req.TargetSeq)
	if err != nil {
		releaseRollbackAdvisoryLock(ctx, canonicalRunID, unlock)

		return BeginRemoteRollbackResult{}, err
	}

	token, err := newLeaseToken()
	if err != nil {
		releaseRollbackAdvisoryLock(ctx, canonicalRunID, unlock)

		return BeginRemoteRollbackResult{}, err
	}

	candidateMap := make(map[string]journalsqlc.Action, len(candidates))
	actions := make([]Action, 0, len(candidates))

	for _, c := range candidates {
		act := actionFromRow(c)
		candidateMap[act.ID] = c
		actions = append(actions, act)
	}

	var targetSeqCopy *int32
	if req.TargetSeq != nil {
		targetSeqCopy = new(*req.TargetSeq)
	}

	ttl := s.effectiveRollbackLeaseTTL()
	expiresAt := time.Now().UTC().Add(ttl)

	lease := &rollbackLease{
		token:         token,
		tenantID:      tid,
		runID:         rid,
		initialStatus: runRow.Status,
		currentStatus: runRow.Status,
		targetSeq:     targetSeqCopy,
		candidates:    candidateMap,
		reported:      make(map[string]bool, len(candidates)),
		unlock:        unlock,
		expiresAt:     expiresAt,
	}

	s.leaseMu.Lock()
	if s.rollbackLeases == nil {
		s.rollbackLeases = make(map[string]*rollbackLease)
	}
	lease.timer = time.AfterFunc(ttl, func() {
		s.expireRollbackLease(token)
	})
	s.rollbackLeases[token] = lease
	s.leaseMu.Unlock()

	slog.InfoContext(ctx, "remote rollback lease acquired",
		slog.String("run_id", canonicalRunID),
		slog.String("tenant_id", formatUUID(tid)),
		slog.Int("candidate_count", len(actions)),
		slog.Time("lease_expires_at", expiresAt),
	)

	return BeginRemoteRollbackResult{
		LeaseToken:     token,
		RunID:          canonicalRunID,
		RunStatus:      runRow.Status,
		Candidates:     actions,
		LeaseExpiresAt: expiresAt,
	}, nil
}

// ReportRemoteRollbackStep validates the caller's rollback lease, persists the
// outcome for a single candidate action, publishes a WatchRun action event, and
// refreshes the lease inactivity timer.
func (s *JournalService) ReportRemoteRollbackStep(ctx context.Context, req ReportRemoteRollbackStepRequest) (ReportRemoteRollbackStepResult, error) {
	tid, err := parseUUID("tenant_id", req.TenantID)
	if err != nil {
		return ReportRemoteRollbackStepResult{}, err
	}

	rid, err := parseUUID("run_id", req.RunID)
	if err != nil {
		return ReportRemoteRollbackStepResult{}, err
	}

	token := strings.TrimSpace(req.LeaseToken)
	if token == "" {
		return ReportRemoteRollbackStepResult{}, validationError("lease_token is required")
	}

	aid, err := parseUUID("action_id", req.ActionID)
	if err != nil {
		return ReportRemoteRollbackStepResult{}, err
	}
	actionID := formatUUID(aid)

	status := strings.ToUpper(strings.TrimSpace(req.Status))
	switch status {
	case RollbackStepRolledBack, RollbackStepFailed, RollbackStepSkippedNoInverse, RollbackStepSkippedClientOnly:
	default:
		return ReportRemoteRollbackStepResult{}, validationError(fmt.Sprintf("invalid rollback step status %q", req.Status))
	}

	var errMsg *string
	if status == RollbackStepFailed {
		if req.ErrorMessage != nil && strings.TrimSpace(*req.ErrorMessage) != "" {
			errMsg = new(*req.ErrorMessage)
		} else {
			errMsg = new(defaultRollbackStepErr)
		}
	} else if req.ErrorMessage != nil && strings.TrimSpace(*req.ErrorMessage) != "" {
		errMsg = new(*req.ErrorMessage)
	}

	lease, candidate, err := s.beginLeaseStep(token, tid, rid, actionID)
	if err != nil {
		return ReportRemoteRollbackStepResult{}, err
	}

	saveCtx, cancel := persistContext(ctx)
	defer cancel()

	var (
		updatedRow    journalsqlc.Action
		updatedRunRow journalsqlc.Run
		hasDBUpdate   bool
		runUpdated    bool
		persistError  error
	)

	if status == RollbackStepRolledBack || status == RollbackStepFailed {
		currentStatus := leaseCurrentStatus(lease)
		persistError = s.repo.InTx(saveCtx, func(q journalsqlc.Querier) error {
			var txErr error

			switch status {
			case RollbackStepRolledBack:
				updatedRow, txErr = q.MarkActionRolledBack(saveCtx, candidate.ID)
			case RollbackStepFailed:
				updatedRow, txErr = q.MarkActionRollbackFailed(saveCtx, journalsqlc.MarkActionRollbackFailedParams{
					ID:           candidate.ID,
					ErrorMessage: null.StringFrom(*errMsg),
				})
			}
			if txErr != nil {
				return txErr
			}

			hasDBUpdate = true

			if status == RollbackStepFailed || currentStatus != RunStatusPartialRollback {
				updatedRunRow, txErr = q.UpdateRunStatus(saveCtx, journalsqlc.UpdateRunStatusParams{
					ID:       rid,
					Status:   RunStatusPartialRollback,
					TenantID: tid,
				})
				if txErr != nil {
					return txErr
				}

				runUpdated = true
			}

			return nil
		})
	}

	if persistError != nil {
		s.abortLeaseStep(ctx, lease)

		return ReportRemoteRollbackStepResult{}, fmt.Errorf("record rollback step for action %s: %w", actionID, persistError)
	}

	if hasDBUpdate {
		s.publishAction(saveCtx, actionFromRow(updatedRow))
	}

	if runUpdated {
		s.publishRun(saveCtx, s.hydrateRun(saveCtx, updatedRunRow))
	}

	expiresAt, leaseClosed, hasProgress, unlockFn := s.completeLeaseStep(lease, actionID, status, errMsg, runUpdated)
	if leaseClosed {
		if hasProgress {
			s.markPartialRollback(saveCtx, tid, rid)
		}
		releaseRollbackAdvisoryLock(saveCtx, formatUUID(rid), unlockFn)

		return ReportRemoteRollbackStepResult{}, conflictError("rollback lease closed during step execution")
	}

	s.recordRollbackMetric(status, candidate.AdapterName)

	return ReportRemoteRollbackStepResult{
		Step: RollbackStepResult{
			ActionID:     actionID,
			SeqNum:       candidate.SeqNum,
			ToolName:     candidate.ToolName,
			AdapterName:  candidate.AdapterName,
			Status:       status,
			ErrorMessage: errMsg,
		},
		LeaseExpiresAt: expiresAt,
	}, nil
}

// FinishRemoteRollback finalizes the run status based on the reported steps and
// immediately releases the lease's advisory lock.
func (s *JournalService) FinishRemoteRollback(ctx context.Context, req FinishRemoteRollbackRequest) (RollbackResult, error) {
	tid, err := parseUUID("tenant_id", req.TenantID)
	if err != nil {
		return RollbackResult{}, err
	}

	rid, err := parseUUID("run_id", req.RunID)
	if err != nil {
		return RollbackResult{}, err
	}

	token := strings.TrimSpace(req.LeaseToken)
	if token == "" {
		return RollbackResult{}, validationError("lease_token is required")
	}

	lease, err := s.claimLeaseForFinish(token, tid, rid)
	if err != nil {
		return RollbackResult{}, err
	}

	canonicalRunID := formatUUID(rid)
	saveCtx, cancel := persistContext(ctx)
	defer cancel()
	defer releaseRollbackAdvisoryLock(saveCtx, canonicalRunID, lease.unlock)

	result := RollbackResult{
		RunID:           canonicalRunID,
		RunStatus:       lease.initialStatus,
		RolledBackCount: lease.rolledBackCount,
		SkippedCount:    lease.skippedCount,
	}

	switch {
	case req.ErrorMessage != nil && strings.TrimSpace(*req.ErrorMessage) != "":
		result.ErrorMessage = new(*req.ErrorMessage)
	case lease.lastError != nil:
		result.ErrorMessage = new(*lease.lastError)
	}

	if req.Aborted && lease.rolledBackCount == 0 && lease.failedCount == 0 {
		errText := ""
		if result.ErrorMessage != nil {
			errText = *result.ErrorMessage
		}
		s.publishRollbackEvent(
			saveCtx,
			formatUUID(tid),
			events.SubjectRollbackFailed,
			result.RunID,
			result.RunStatus,
			0,
			0,
			int(result.SkippedCount),
			lease.targetSeq,
			errText,
		)

		slog.WarnContext(saveCtx, "remote rollback aborted before any action changed",
			slog.String("run_id", canonicalRunID),
			slog.String("tenant_id", formatUUID(tid)),
		)

		return result, nil
	}

	if !req.Aborted && lease.targetSeq != nil && len(lease.candidates) == 0 {
		return result, nil
	}

	finalStatus := RunStatusRolledBack

	switch {
	case lease.failedCount > 0 || lease.skippedCount > 0 || req.Aborted:
		finalStatus = RunStatusPartialRollback
	default:
		remaining, remErr := s.repo.ListRollbackCandidates(saveCtx, rid)
		if remErr != nil {
			return RollbackResult{}, fmt.Errorf("list remaining rollback candidates: %w", remErr)
		}

		if len(remaining) > 0 {
			finalStatus = RunStatusPartialRollback
		}
	}

	updatedRunRow, err := s.repo.UpdateRunStatus(saveCtx, journalsqlc.UpdateRunStatusParams{
		ID:       rid,
		Status:   finalStatus,
		TenantID: tid,
	})
	if err != nil {
		return RollbackResult{}, fmt.Errorf("update run status after remote rollback: %w", err)
	}

	result.RunStatus = updatedRunRow.Status
	s.publishRun(saveCtx, s.hydrateRun(saveCtx, updatedRunRow))

	subject := events.SubjectRollbackCompleted
	if lease.failedCount > 0 || req.Aborted {
		subject = events.SubjectRollbackFailed
	}
	errText := ""
	if result.ErrorMessage != nil {
		errText = *result.ErrorMessage
	}
	s.publishRollbackEvent(
		saveCtx,
		formatUUID(tid),
		subject,
		result.RunID,
		result.RunStatus,
		int(result.RolledBackCount),
		int(lease.failedCount),
		int(result.SkippedCount),
		lease.targetSeq,
		errText,
	)

	slog.InfoContext(saveCtx, "remote rollback finished",
		slog.String("run_id", canonicalRunID),
		slog.String("run_status", result.RunStatus),
		slog.Int("rolled_back_count", int(result.RolledBackCount)),
		slog.Int("skipped_count", int(result.SkippedCount)),
		slog.Bool("aborted", req.Aborted),
	)

	return result, nil
}

// CloseRollbackLeases stops all active remote rollback lease timers, marks any
// leases with recorded progress as PARTIAL_ROLLBACK, and releases their
// PostgreSQL advisory locks. Leases with an in-flight step release themselves
// as soon as that step completes.
func (s *JournalService) CloseRollbackLeases(ctx context.Context) {
	type drainedLease struct {
		tid         pgtype.UUID
		rid         pgtype.UUID
		hasProgress bool
		unlock      func() error
	}

	var drained []drainedLease

	s.leaseMu.Lock()
	for token, lease := range s.rollbackLeases {
		lease.mu.Lock()
		if lease.timer != nil {
			lease.timer.Stop()
			lease.timer = nil
		}
		lease.closed = true
		if !lease.inFlight {
			drained = append(drained, drainedLease{
				tid:         lease.tenantID,
				rid:         lease.runID,
				hasProgress: lease.rolledBackCount > 0 || lease.failedCount > 0,
				unlock:      lease.unlock,
			})
		}
		lease.mu.Unlock()
		delete(s.rollbackLeases, token)
	}
	s.leaseMu.Unlock()

	if len(drained) == 0 {
		return
	}

	cleanupCtx, cancel := persistContext(ctx)
	defer cancel()

	for _, item := range drained {
		if item.hasProgress {
			s.markPartialRollback(cleanupCtx, item.tid, item.rid)
		}
		releaseRollbackAdvisoryLock(cleanupCtx, formatUUID(item.rid), item.unlock)
	}
}

func (s *JournalService) effectiveRollbackLeaseTTL() time.Duration {
	if s.rollbackLeaseTTL <= 0 {
		return defaultRollbackLeaseTTL
	}

	return s.rollbackLeaseTTL
}

func (s *JournalService) beginLeaseStep(token string, tid, rid pgtype.UUID, actionID string) (*rollbackLease, journalsqlc.Action, error) {
	s.leaseMu.Lock()
	lease, ok := s.rollbackLeases[token]
	if !ok {
		s.leaseMu.Unlock()
		return nil, journalsqlc.Action{}, notFoundError("rollback lease not found or expired")
	}

	lease.mu.Lock()
	if lease.closed || lease.tenantID != tid || lease.runID != rid {
		lease.mu.Unlock()
		s.leaseMu.Unlock()

		return nil, journalsqlc.Action{}, notFoundError("rollback lease not found or expired")
	}

	if lease.inFlight {
		lease.mu.Unlock()
		s.leaseMu.Unlock()

		return nil, journalsqlc.Action{}, conflictError("another rollback step is already in progress for this lease")
	}

	candidate, exists := lease.candidates[actionID]
	if !exists {
		lease.mu.Unlock()
		s.leaseMu.Unlock()

		return nil, journalsqlc.Action{}, validationError("action_id is not a candidate for this rollback lease")
	}

	if lease.reported[actionID] {
		lease.mu.Unlock()
		s.leaseMu.Unlock()

		return nil, journalsqlc.Action{}, conflictError("rollback step was already reported for this action")
	}

	lease.inFlight = true
	lease.mu.Unlock()
	s.leaseMu.Unlock()

	return lease, candidate, nil
}

func (s *JournalService) abortLeaseStep(ctx context.Context, lease *rollbackLease) {
	lease.mu.Lock()
	lease.inFlight = false
	leaseClosed := lease.closed
	hasProgress := lease.rolledBackCount > 0 || lease.failedCount > 0
	tid, rid := lease.tenantID, lease.runID
	unlockFn := lease.unlock
	lease.mu.Unlock()

	if leaseClosed {
		cleanupCtx, cancel := persistContext(ctx)
		defer cancel()

		if hasProgress {
			s.markPartialRollback(cleanupCtx, tid, rid)
		}
		releaseRollbackAdvisoryLock(cleanupCtx, formatUUID(rid), unlockFn)
	}
}

func leaseCurrentStatus(lease *rollbackLease) string {
	lease.mu.Lock()
	defer lease.mu.Unlock()

	return lease.currentStatus
}

func (s *JournalService) completeLeaseStep(
	lease *rollbackLease,
	actionID string,
	status string,
	errMsg *string,
	runMarkedPartial bool,
) (expiresAt time.Time, leaseClosed bool, hasProgress bool, unlockFn func() error) {
	ttl := s.effectiveRollbackLeaseTTL()

	lease.mu.Lock()
	defer lease.mu.Unlock()

	lease.reported[actionID] = true
	if runMarkedPartial {
		lease.currentStatus = RunStatusPartialRollback
	}
	switch status {
	case RollbackStepRolledBack:
		lease.rolledBackCount++
	case RollbackStepFailed:
		lease.failedCount++
		if errMsg != nil {
			lease.lastError = new(*errMsg)
		}
	case RollbackStepSkippedNoInverse, RollbackStepSkippedClientOnly:
		lease.skippedCount++
	}

	lease.inFlight = false
	if lease.closed {
		return time.Time{}, true, lease.rolledBackCount > 0 || lease.failedCount > 0, lease.unlock
	}

	expiresAt = time.Now().UTC().Add(ttl)
	lease.expiresAt = expiresAt
	if lease.timer != nil {
		lease.timer.Stop()
	}
	token := lease.token
	lease.timer = time.AfterFunc(ttl, func() {
		s.expireRollbackLease(token)
	})

	return expiresAt, false, false, nil
}

func (s *JournalService) claimLeaseForFinish(token string, tid, rid pgtype.UUID) (*rollbackLease, error) {
	s.leaseMu.Lock()
	lease, ok := s.rollbackLeases[token]
	if !ok {
		s.leaseMu.Unlock()
		return nil, notFoundError("rollback lease not found or expired")
	}

	lease.mu.Lock()
	if lease.closed || lease.tenantID != tid || lease.runID != rid {
		lease.mu.Unlock()
		s.leaseMu.Unlock()

		return nil, notFoundError("rollback lease not found or expired")
	}

	if lease.inFlight {
		lease.mu.Unlock()
		s.leaseMu.Unlock()

		return nil, conflictError("rollback step is currently in progress")
	}

	if lease.timer != nil {
		lease.timer.Stop()
		lease.timer = nil
	}
	lease.closed = true
	delete(s.rollbackLeases, token)
	lease.mu.Unlock()
	s.leaseMu.Unlock()

	return lease, nil
}

func (s *JournalService) expireRollbackLease(token string) {
	s.leaseMu.Lock()
	lease, ok := s.rollbackLeases[token]
	if !ok {
		s.leaseMu.Unlock()
		return
	}

	lease.mu.Lock()
	if lease.closed {
		lease.mu.Unlock()
		s.leaseMu.Unlock()
		return
	}

	now := time.Now().UTC()
	if now.Before(lease.expiresAt) {
		lease.timer = time.AfterFunc(time.Until(lease.expiresAt), func() {
			s.expireRollbackLease(token)
		})
		lease.mu.Unlock()
		s.leaseMu.Unlock()
		return
	}

	if lease.inFlight {
		lease.timer = time.AfterFunc(rollbackLeaseBusyRetry, func() {
			s.expireRollbackLease(token)
		})
		lease.mu.Unlock()
		s.leaseMu.Unlock()
		return
	}

	lease.closed = true
	lease.timer = nil
	delete(s.rollbackLeases, token)
	hasProgress := lease.rolledBackCount > 0 || lease.failedCount > 0
	tid, rid := lease.tenantID, lease.runID
	unlockFn := lease.unlock
	lease.mu.Unlock()
	s.leaseMu.Unlock()

	cleanupCtx, cancel := context.WithTimeout(context.Background(), persistCleanupTimeout)
	defer cancel()

	canonicalRunID := formatUUID(rid)
	if hasProgress {
		s.markPartialRollback(cleanupCtx, tid, rid)
	}
	releaseRollbackAdvisoryLock(cleanupCtx, canonicalRunID, unlockFn)

	slog.WarnContext(cleanupCtx, "expired remote rollback lease and released advisory lock",
		slog.String("run_id", canonicalRunID),
		slog.String("tenant_id", formatUUID(tid)),
		slog.Bool("has_progress", hasProgress),
	)
}

func (s *JournalService) markPartialRollback(ctx context.Context, tid, rid pgtype.UUID) {
	updatedRunRow, err := s.repo.UpdateRunStatus(ctx, journalsqlc.UpdateRunStatusParams{
		ID:       rid,
		Status:   RunStatusPartialRollback,
		TenantID: tid,
	})
	if err != nil {
		slog.WarnContext(ctx, "failed to mark run as partial rollback",
			slog.String("run_id", formatUUID(rid)),
			slog.Any("error", err),
		)

		return
	}

	s.publishRun(ctx, s.hydrateRun(ctx, updatedRunRow))
}

func releaseRollbackAdvisoryLock(ctx context.Context, runID string, unlock func() error) {
	if unlock == nil {
		return
	}

	if err := unlock(); err != nil {
		slog.WarnContext(ctx, "failed to release rollback advisory lock",
			slog.String("run_id", runID),
			slog.Any("error", err),
		)
	}
}

func newLeaseToken() (string, error) {
	var b [rollbackLeaseTokenBytes]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate rollback lease token: %w", err)
	}

	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func rollbackLockKey(runID pgtype.UUID) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte("monitoring:rollback:"))
	_, _ = h.Write(runID.Bytes[:])

	return int64(h.Sum64())
}

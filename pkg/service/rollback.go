package service

import (
	"context"
	"fmt"
	"hash/fnv"
	"log/slog"
	"strings"
	"time"

	null "github.com/aarondl/null/v9"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/firstaxel/monitoring/pkg/adapter"
	"github.com/firstaxel/monitoring/pkg/db"
	journalsqlc "github.com/firstaxel/monitoring/pkg/db/journal/sqlc"
	"github.com/firstaxel/monitoring/pkg/events"
	"github.com/firstaxel/monitoring/pkg/policy"
)

const (
	clientOnlyFilesystemAdapter = "filesystem"
	skipClientOnlyMessage       = "skipped client-local filesystem action on server; roll back locally with agent-undo rollback --server"
	defaultRollbackLeaseTTL     = 5 * time.Minute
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

	hasLease, err := s.repo.HasActiveRollbackLeaseForRun(ctx, journalsqlc.HasActiveRollbackLeaseForRunParams{
		RunID:     rid,
		ExpiresAt: pgtype.Timestamptz{Time: time.Now().UTC(), Valid: true},
	})
	if err != nil {
		return RollbackResult{}, fmt.Errorf("check active rollback lease: %w", err)
	}
	if hasLease {
		return RollbackResult{}, conflictError("rollback already in progress for this run")
	}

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
	return listRollbackCandidatesWithQuerier(ctx, s.repo, runID, targetSeq)
}

func listRollbackCandidatesWithQuerier(ctx context.Context, q journalsqlc.Querier, runID pgtype.UUID, targetSeq *int32) ([]journalsqlc.Action, error) {
	if targetSeq == nil {
		candidates, err := q.ListRollbackCandidates(ctx, runID)
		if err != nil {
			return nil, fmt.Errorf("list rollback candidates: %w", err)
		}

		return candidates, nil
	}

	candidates, err := q.ListRollbackCandidatesAfterSeq(ctx, journalsqlc.ListRollbackCandidatesAfterSeqParams{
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

// BeginRemoteRollback persists an inactivity-bounded remote rollback lease in
// journal_db and returns the ordered rollback candidates so a remote CLI client
// can execute local inverse plans against any journal service replica. Quota is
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

	canonicalRunID := formatUUID(rid)

	unlock, locked, err := s.repo.TryAdvisoryLock(ctx, rollbackLockKey(rid))
	if err != nil {
		return BeginRemoteRollbackResult{}, fmt.Errorf("acquire rollback lock: %w", err)
	}
	if !locked {
		return BeginRemoteRollbackResult{}, conflictError("rollback already in progress for this run")
	}
	defer releaseRollbackAdvisoryLock(ctx, canonicalRunID, unlock)

	leaseID, err := newUUID()
	if err != nil {
		return BeginRemoteRollbackResult{}, err
	}

	var targetSeq null.Int64
	if req.TargetSeq != nil {
		targetSeq = null.Int64From(int64(*req.TargetSeq))
	}

	now := time.Now().UTC()
	expiresAt := now.Add(s.effectiveRollbackLeaseTTL())

	var (
		runRow     journalsqlc.Run
		candidates []journalsqlc.Action
		leaseRow   journalsqlc.RollbackLease
	)

	if err := s.repo.InTx(ctx, func(q journalsqlc.Querier) error {
		var txErr error
		runRow, txErr = q.GetRun(ctx, journalsqlc.GetRunParams{
			ID:       rid,
			TenantID: tid,
		})
		if txErr != nil {
			if db.IsNotFound(txErr) {
				return notFoundError("run not found")
			}

			return fmt.Errorf("get run for remote rollback: %w", txErr)
		}

		if _, txErr = q.DeleteExpiredRollbackLeasesForRun(ctx, journalsqlc.DeleteExpiredRollbackLeasesForRunParams{
			RunID:     rid,
			ExpiresAt: pgtype.Timestamptz{Time: now, Valid: true},
		}); txErr != nil {
			return fmt.Errorf("delete expired rollback leases: %w", txErr)
		}

		leaseRow, txErr = q.CreateRollbackLease(ctx, journalsqlc.CreateRollbackLeaseParams{
			LeaseID:   leaseID,
			RunID:     rid,
			TenantID:  tid,
			TargetSeq: targetSeq,
			ExpiresAt: pgtype.Timestamptz{Time: expiresAt, Valid: true},
		})
		if txErr != nil {
			if db.IsNotFound(txErr) || db.IsUniqueViolation(txErr) {
				return conflictError("rollback already in progress for this run")
			}

			return fmt.Errorf("create rollback lease: %w", txErr)
		}

		candidates, txErr = listRollbackCandidatesWithQuerier(ctx, q, rid, req.TargetSeq)

		return txErr
	}); err != nil {
		return BeginRemoteRollbackResult{}, err
	}

	actions := make([]Action, 0, len(candidates))
	for _, c := range candidates {
		actions = append(actions, actionFromRow(c))
	}

	token := formatUUID(leaseRow.LeaseID)
	finalExpiresAt := timestampToTime(leaseRow.ExpiresAt)

	slog.InfoContext(ctx, "remote rollback lease acquired",
		slog.String("run_id", canonicalRunID),
		slog.String("tenant_id", formatUUID(tid)),
		slog.Int("candidate_count", len(actions)),
		slog.Time("lease_expires_at", finalExpiresAt),
	)

	return BeginRemoteRollbackResult{
		LeaseToken:     token,
		RunID:          canonicalRunID,
		RunStatus:      runRow.Status,
		Candidates:     actions,
		LeaseExpiresAt: finalExpiresAt,
	}, nil
}

// ReportRemoteRollbackStep validates and extends the persistent rollback lease,
// persists the outcome for a single candidate action, and publishes WatchRun
// events. Because lease state lives in journal_db, any replica may handle it.
func (s *JournalService) ReportRemoteRollbackStep(ctx context.Context, req ReportRemoteRollbackStepRequest) (ReportRemoteRollbackStepResult, error) {
	tid, err := parseUUID("tenant_id", req.TenantID)
	if err != nil {
		return ReportRemoteRollbackStepResult{}, err
	}

	rid, err := parseUUID("run_id", req.RunID)
	if err != nil {
		return ReportRemoteRollbackStepResult{}, err
	}

	leaseID, err := parseLeaseToken(req.LeaseToken)
	if err != nil {
		return ReportRemoteRollbackStepResult{}, err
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

	saveCtx, cancel := persistContext(ctx)
	defer cancel()

	now := time.Now().UTC()
	newExpiresAt := now.Add(s.effectiveRollbackLeaseTTL())

	var (
		candidate     journalsqlc.Action
		updatedRow    journalsqlc.Action
		updatedRunRow journalsqlc.Run
		leaseRow      journalsqlc.RollbackLease
		hasDBUpdate   bool
		runUpdated    bool
	)

	if err := s.repo.InTx(saveCtx, func(q journalsqlc.Querier) error {
		var txErr error
		leaseRow, txErr = q.ExtendRollbackLease(saveCtx, journalsqlc.ExtendRollbackLeaseParams{
			LeaseID:      leaseID,
			RunID:        rid,
			TenantID:     tid,
			NewExpiresAt: pgtype.Timestamptz{Time: newExpiresAt, Valid: true},
			Now:          pgtype.Timestamptz{Time: now, Valid: true},
		})
		if txErr != nil {
			if db.IsNotFound(txErr) {
				return notFoundError("rollback lease not found or expired")
			}

			return fmt.Errorf("extend rollback lease: %w", txErr)
		}

		runRow, txErr := q.GetRun(saveCtx, journalsqlc.GetRunParams{
			ID:       rid,
			TenantID: tid,
		})
		if txErr != nil {
			if db.IsNotFound(txErr) {
				return notFoundError("run not found")
			}

			return fmt.Errorf("get run for rollback step: %w", txErr)
		}

		actions, txErr := q.ListActionsByRun(saveCtx, rid)
		if txErr != nil {
			return fmt.Errorf("list actions for rollback step: %w", txErr)
		}

		found := false
		for _, a := range actions {
			if a.ID == aid {
				candidate = a
				found = true

				break
			}
		}
		if !found || candidate.Classification != string(policy.Reversible) {
			return validationError("action_id is not a candidate for this rollback lease")
		}
		if leaseRow.TargetSeq.Valid && int64(candidate.SeqNum) <= leaseRow.TargetSeq.Int64 {
			return validationError("action_id is not a candidate for this rollback lease")
		}
		if candidate.Status == ActionStatusRolledBack {
			return conflictError("rollback step was already reported for this action")
		}
		if candidate.Status != ActionStatusExecuted && candidate.Status != ActionStatusRollbackFailed {
			return validationError("action_id is not a candidate for this rollback lease")
		}

		if status == RollbackStepRolledBack || status == RollbackStepFailed {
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
				return fmt.Errorf("record rollback step for action %s: %w", actionID, txErr)
			}

			hasDBUpdate = true

			if status == RollbackStepFailed || runRow.Status != RunStatusPartialRollback {
				updatedRunRow, txErr = q.UpdateRunStatus(saveCtx, journalsqlc.UpdateRunStatusParams{
					ID:       rid,
					Status:   RunStatusPartialRollback,
					TenantID: tid,
				})
				if txErr != nil {
					return fmt.Errorf("update run status for rollback step: %w", txErr)
				}

				runUpdated = true
			}
		}

		return nil
	}); err != nil {
		return ReportRemoteRollbackStepResult{}, err
	}

	if hasDBUpdate {
		s.publishAction(saveCtx, actionFromRow(updatedRow))
	}

	if runUpdated {
		s.publishRun(saveCtx, s.hydrateRun(saveCtx, updatedRunRow))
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
		LeaseExpiresAt: timestampToTime(leaseRow.ExpiresAt),
	}, nil
}

// FinishRemoteRollback verifies and deletes the persistent rollback lease and
// finalizes the run status from journal_db action rows.
func (s *JournalService) FinishRemoteRollback(ctx context.Context, req FinishRemoteRollbackRequest) (RollbackResult, error) {
	tid, err := parseUUID("tenant_id", req.TenantID)
	if err != nil {
		return RollbackResult{}, err
	}

	rid, err := parseUUID("run_id", req.RunID)
	if err != nil {
		return RollbackResult{}, err
	}

	leaseID, err := parseLeaseToken(req.LeaseToken)
	if err != nil {
		return RollbackResult{}, err
	}

	canonicalRunID := formatUUID(rid)
	saveCtx, cancel := persistContext(ctx)
	defer cancel()

	now := time.Now().UTC()

	var (
		result          RollbackResult
		failedCount     int32
		targetSeq       *int32
		updatedRunRow   journalsqlc.Run
		runUpdated      bool
		abortedNoChange bool
	)

	if err := s.repo.InTx(saveCtx, func(q journalsqlc.Querier) error {
		leaseRow, txErr := q.DeleteRollbackLease(saveCtx, journalsqlc.DeleteRollbackLeaseParams{
			LeaseID:   leaseID,
			RunID:     rid,
			TenantID:  tid,
			ExpiresAt: pgtype.Timestamptz{Time: now, Valid: true},
		})
		if txErr != nil {
			if db.IsNotFound(txErr) {
				return notFoundError("rollback lease not found or expired")
			}

			return fmt.Errorf("delete rollback lease: %w", txErr)
		}

		runRow, txErr := q.GetRun(saveCtx, journalsqlc.GetRunParams{
			ID:       rid,
			TenantID: tid,
		})
		if txErr != nil {
			if db.IsNotFound(txErr) {
				return notFoundError("run not found")
			}

			return fmt.Errorf("get run for finishing remote rollback: %w", txErr)
		}

		actions, txErr := q.ListActionsByRun(saveCtx, rid)
		if txErr != nil {
			return fmt.Errorf("list actions for finishing remote rollback: %w", txErr)
		}

		if leaseRow.TargetSeq.Valid {
			targetSeq = new(int32(leaseRow.TargetSeq.Int64))
		}

		var (
			rolledBackCount int32
			skippedCount    int32
			candidatesCount int
			hasRemaining    bool
			lastError       *string
		)

		for _, a := range actions {
			if a.Classification != string(policy.Reversible) {
				continue
			}

			if a.Status == ActionStatusExecuted || a.Status == ActionStatusRollbackFailed {
				hasRemaining = true
			}

			if leaseRow.TargetSeq.Valid && int64(a.SeqNum) <= leaseRow.TargetSeq.Int64 {
				continue
			}

			switch a.Status {
			case ActionStatusRolledBack:
				candidatesCount++
				if !leaseRow.CreatedAt.Valid || (a.RolledBackAt.Valid && !a.RolledBackAt.Time.Before(leaseRow.CreatedAt.Time)) {
					rolledBackCount++
				}
			case ActionStatusRollbackFailed:
				candidatesCount++
				failedCount++
				if lastError == nil && a.ErrorMessage.Valid && strings.TrimSpace(a.ErrorMessage.String) != "" {
					lastError = new(a.ErrorMessage.String)
				}
			case ActionStatusExecuted:
				candidatesCount++
				if !req.Aborted {
					skippedCount++
				}
			}
		}

		result = RollbackResult{
			RunID:           canonicalRunID,
			RunStatus:       runRow.Status,
			RolledBackCount: rolledBackCount,
			SkippedCount:    skippedCount,
		}

		switch {
		case req.ErrorMessage != nil && strings.TrimSpace(*req.ErrorMessage) != "":
			result.ErrorMessage = new(*req.ErrorMessage)
		case lastError != nil:
			result.ErrorMessage = new(*lastError)
		}

		if req.Aborted && rolledBackCount == 0 && failedCount == 0 {
			abortedNoChange = true

			return nil
		}

		if !req.Aborted && leaseRow.TargetSeq.Valid && candidatesCount == 0 {
			return nil
		}

		finalStatus := RunStatusRolledBack
		if failedCount > 0 || skippedCount > 0 || req.Aborted || hasRemaining {
			finalStatus = RunStatusPartialRollback
		}

		updatedRunRow, txErr = q.UpdateRunStatus(saveCtx, journalsqlc.UpdateRunStatusParams{
			ID:       rid,
			Status:   finalStatus,
			TenantID: tid,
		})
		if txErr != nil {
			return fmt.Errorf("update run status after remote rollback: %w", txErr)
		}

		result.RunStatus = updatedRunRow.Status
		runUpdated = true

		return nil
	}); err != nil {
		return RollbackResult{}, err
	}

	errText := ""
	if result.ErrorMessage != nil {
		errText = *result.ErrorMessage
	}

	if abortedNoChange {
		s.publishRollbackEvent(
			saveCtx,
			formatUUID(tid),
			events.SubjectRollbackFailed,
			result.RunID,
			result.RunStatus,
			0,
			0,
			int(result.SkippedCount),
			targetSeq,
			errText,
		)

		slog.WarnContext(saveCtx, "remote rollback aborted before any action changed",
			slog.String("run_id", canonicalRunID),
			slog.String("tenant_id", formatUUID(tid)),
		)

		return result, nil
	}

	if !runUpdated {
		return result, nil
	}

	s.publishRun(saveCtx, s.hydrateRun(saveCtx, updatedRunRow))

	subject := events.SubjectRollbackCompleted
	if failedCount > 0 || req.Aborted {
		subject = events.SubjectRollbackFailed
	}
	s.publishRollbackEvent(
		saveCtx,
		formatUUID(tid),
		subject,
		result.RunID,
		result.RunStatus,
		int(result.RolledBackCount),
		int(failedCount),
		int(result.SkippedCount),
		targetSeq,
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

func (s *JournalService) effectiveRollbackLeaseTTL() time.Duration {
	if s.rollbackLeaseTTL <= 0 {
		return defaultRollbackLeaseTTL
	}

	return s.rollbackLeaseTTL
}

func parseLeaseToken(raw string) (pgtype.UUID, error) {
	token := strings.TrimSpace(raw)
	if token == "" {
		return pgtype.UUID{}, validationError("lease_token is required")
	}

	var id pgtype.UUID
	if err := id.Scan(token); err != nil || !id.Valid {
		return pgtype.UUID{}, notFoundError("rollback lease not found or expired")
	}

	return id, nil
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

func rollbackLockKey(runID pgtype.UUID) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte("monitoring:rollback:"))
	_, _ = h.Write(runID.Bytes[:])

	return int64(h.Sum64())
}

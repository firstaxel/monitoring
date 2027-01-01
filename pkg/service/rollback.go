package service

import (
	"context"
	"fmt"
	"hash/fnv"
	"log/slog"

	null "github.com/aarondl/null/v9"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/firstaxel/monitoring/pkg/adapter"
	"github.com/firstaxel/monitoring/pkg/db"
	journalsqlc "github.com/firstaxel/monitoring/pkg/db/journal/sqlc"
)

const (
	clientOnlyFilesystemAdapter = "filesystem"
	skipClientOnlyMessage       = "skipped client-local filesystem action on server; roll back locally with agent-undo rollback --server"
)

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

			return s.recordRollbackFailure(ctx, tid, rid, candidate, errMsg, result)
		}

		adapterCtx := adapter.WithOrgID(ctx, formatUUID(tid))
		if execErr := connAdapter.ExecuteRollback(adapterCtx, candidate.InversePlanJson); execErr != nil {
			return s.recordRollbackFailure(ctx, tid, rid, candidate, execErr.Error(), result)
		}

		saveCtx, cancel := persistContext(ctx)
		updatedActionRow, markErr := s.repo.MarkActionRolledBack(saveCtx, candidate.ID)
		cancel()

		if markErr != nil {
			return RollbackResult{}, fmt.Errorf("mark action %s rolled back: %w", actionID, markErr)
		}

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

	return result, nil
}

func rollbackLockKey(runID pgtype.UUID) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte("monitoring:rollback:"))
	_, _ = h.Write(runID.Bytes[:])

	return int64(h.Sum64())
}

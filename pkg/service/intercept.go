package service

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	null "github.com/aarondl/null/v9"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/firstaxel/monitoring/pkg/adapter"
	"github.com/firstaxel/monitoring/pkg/db"
	journalsqlc "github.com/firstaxel/monitoring/pkg/db/journal/sqlc"
	"github.com/firstaxel/monitoring/pkg/policy"
)

const (
	maxSeqNumRetries = 5
	dryRunReason     = "dry run: tool call was not forwarded"
)

// PolicyProvider resolves the active policy engine for a tenant without
// coupling JournalService to policy_db.
type PolicyProvider interface {
	ActiveEngine(ctx context.Context, tenantID string) (*policy.Engine, error)
}

// ForwardFunc invokes the downstream target tool and returns its raw JSON result.
type ForwardFunc func(ctx context.Context) (json.RawMessage, error)

// InterceptRequest describes an incoming tool call to classify, snapshot,
// optionally forward, and record in the action journal.
type InterceptRequest struct {
	TenantID  string
	RunID     string
	ToolName  string
	Arguments json.RawMessage
	DryRun    bool
}

// InterceptResult describes the outcome of intercepting a single tool call.
type InterceptResult struct {
	Action         Action
	Classification policy.Classification
	Decision       policy.Decision
	Blocked        bool
	DryRun         bool
	Reason         string
	ToolResult     json.RawMessage
	ForwardErr     error
}

type actionRecordParams struct {
	runID           pgtype.UUID
	toolName        string
	adapterName     string
	classification  policy.Classification
	argumentsJSON   []byte
	beforeStateJSON []byte
	afterStateJSON  []byte
	inversePlanJSON []byte
	status          string
	errorMessage    null.String
}

// InterceptCall executes the transport-agnostic 4-step intercept loop:
//  1. Load active tenant policy and classify the tool call.
//  2. For REVERSIBLE calls, capture pre-state, honor dry-run, forward to the
//     target tool, capture post-state, and build the deterministic inverse plan.
//  3. Atomically assign the next seq_num and persist the action inside a
//     journal_db transaction.
//  4. Publish the created action to WatchRun subscribers.
func (s *JournalService) InterceptCall(ctx context.Context, req InterceptRequest, forwardFn ForwardFunc) (InterceptResult, error) {
	tid, err := parseUUID("tenant_id", req.TenantID)
	if err != nil {
		return InterceptResult{}, err
	}

	rid, err := parseUUID("run_id", req.RunID)
	if err != nil {
		return InterceptResult{}, err
	}

	toolName := strings.TrimSpace(req.ToolName)
	if toolName == "" {
		return InterceptResult{}, validationError("tool_name is required")
	}

	args, err := normalizeJSONArgs(req.Arguments)
	if err != nil {
		return InterceptResult{}, err
	}

	runRow, err := s.repo.GetRun(ctx, journalsqlc.GetRunParams{
		ID:       rid,
		TenantID: tid,
	})
	if err != nil {
		if db.IsNotFound(err) {
			return InterceptResult{}, notFoundError("run not found")
		}

		return InterceptResult{}, fmt.Errorf("verify run for intercept: %w", err)
	}

	engine, err := s.resolvePolicyEngine(ctx, req.TenantID)
	if err != nil {
		return InterceptResult{}, err
	}

	decision := engine.Classify(toolName, args)

	activeAdapters := s.adapters
	if s.policies != nil || activeAdapters == nil {
		activeAdapters = s.adapters.ForPolicy(engine.Config())
	}

	matchedAdapter := resolveAdapter(activeAdapters, toolName, args)
	adapterName := matchedAdapter.Name()

	startedAt := time.Now()
	var res InterceptResult

	switch decision.Classification {
	case policy.ReadOnly:
		res, err = s.interceptReadOnly(ctx, formatUUID(tid), rid, toolName, adapterName, args, decision, forwardFn)
	case policy.Reversible:
		dryRun := req.DryRun || runRow.DryRun

		res, err = s.interceptReversible(ctx, formatUUID(tid), rid, toolName, matchedAdapter, args, decision, dryRun, forwardFn)
	default:
		// Fail-closed: IRREVERSIBLE or any unrecognized classification is blocked.
		res, err = s.interceptIrreversible(ctx, formatUUID(tid), rid, toolName, adapterName, args, decision)
	}

	if err == nil {
		s.recordActionMetric(res.Action.Classification, res.Action.Status, res.Action.AdapterName)
		s.recordInterceptDurationMetric(res.Action.AdapterName, res.Action.Classification, time.Since(startedAt))
	}

	return res, err
}

func (s *JournalService) interceptIrreversible(
	ctx context.Context,
	tenantID string,
	runID pgtype.UUID,
	toolName string,
	adapterName string,
	args json.RawMessage,
	decision policy.Decision,
) (InterceptResult, error) {
	action, err := s.persistAction(ctx, actionRecordParams{
		runID:          runID,
		toolName:       toolName,
		adapterName:    adapterName,
		classification: policy.Irreversible,
		argumentsJSON:  args,
		status:         ActionStatusBlocked,
		errorMessage:   null.StringFrom(decision.Reason),
	})
	if err != nil {
		return InterceptResult{}, err
	}

	s.publishAction(ctx, action)
	s.publishActionRecordedEvent(ctx, tenantID, action)

	slog.InfoContext(ctx, "blocked irreversible tool call",
		slog.String("run_id", action.RunID),
		slog.String("tool_name", toolName),
		slog.String("adapter_name", adapterName),
		slog.String("reason", decision.Reason),
	)

	return InterceptResult{
		Action:         action,
		Classification: policy.Irreversible,
		Decision:       decision,
		Blocked:        true,
		Reason:         decision.Reason,
	}, nil
}

func (s *JournalService) interceptReadOnly(
	ctx context.Context,
	tenantID string,
	runID pgtype.UUID,
	toolName string,
	adapterName string,
	args json.RawMessage,
	decision policy.Decision,
	forwardFn ForwardFunc,
) (InterceptResult, error) {
	if forwardFn == nil {
		return InterceptResult{}, validationError("forward function is required")
	}

	toolResult, forwardErr := forwardFn(ctx)

	status := ActionStatusExecuted

	var errMsg null.String
	var afterState []byte

	if forwardErr != nil {
		status = ActionStatusFailed
		errMsg = null.StringFrom(forwardErr.Error())
	} else {
		afterState = sanitizeOptionalJSON(toolResult)
	}

	saveCtx, cancel := persistContext(ctx)
	defer cancel()

	action, err := s.persistAction(saveCtx, actionRecordParams{
		runID:          runID,
		toolName:       toolName,
		adapterName:    adapterName,
		classification: policy.ReadOnly,
		argumentsJSON:  args,
		afterStateJSON: afterState,
		status:         status,
		errorMessage:   errMsg,
	})
	if err != nil {
		return InterceptResult{}, err
	}

	s.publishAction(saveCtx, action)
	s.publishActionRecordedEvent(saveCtx, tenantID, action)

	reason := ""
	if forwardErr != nil {
		reason = forwardErr.Error()
	}

	return InterceptResult{
		Action:         action,
		Classification: policy.ReadOnly,
		Decision:       decision,
		Reason:         reason,
		ToolResult:     toolResult,
		ForwardErr:     forwardErr,
	}, nil
}

func (s *JournalService) interceptReversible(
	ctx context.Context,
	tenantID string,
	runID pgtype.UUID,
	toolName string,
	matchedAdapter adapter.ConnectorAdapter,
	args json.RawMessage,
	decision policy.Decision,
	dryRun bool,
	forwardFn ForwardFunc,
) (InterceptResult, error) {
	adapterName := matchedAdapter.Name()
	canonicalRunID := formatUUID(runID)

	if !dryRun && forwardFn == nil {
		return InterceptResult{}, validationError("forward function is required")
	}

	beforeState, err := matchedAdapter.CaptureBeforeState(adapter.WithOrgID(ctx, tenantID), toolName, args)
	if err != nil {
		reason := fmt.Sprintf("capture before-state failed: %v", err)

		action, persistErr := s.persistAction(ctx, actionRecordParams{
			runID:          runID,
			toolName:       toolName,
			adapterName:    adapterName,
			classification: policy.Reversible,
			argumentsJSON:  args,
			status:         ActionStatusBlocked,
			errorMessage:   null.StringFrom(reason),
		})
		if persistErr != nil {
			return InterceptResult{}, persistErr
		}

		s.publishAction(ctx, action)
		s.publishActionRecordedEvent(ctx, tenantID, action)

		slog.WarnContext(ctx, "blocked reversible action after before-state failure",
			slog.String("run_id", canonicalRunID),
			slog.String("tool_name", toolName),
			slog.String("adapter_name", adapterName),
			slog.Any("error", err),
		)

		return InterceptResult{
			Action:         action,
			Classification: policy.Reversible,
			Decision:       decision,
			Blocked:        true,
			Reason:         reason,
		}, nil
	}

	beforeJSON := sanitizeOptionalJSON(beforeState)

	if dryRun {
		action, persistErr := s.persistAction(ctx, actionRecordParams{
			runID:           runID,
			toolName:        toolName,
			adapterName:     adapterName,
			classification:  policy.Reversible,
			argumentsJSON:   args,
			beforeStateJSON: beforeJSON,
			status:          ActionStatusDryRun,
		})
		if persistErr != nil {
			return InterceptResult{}, persistErr
		}

		s.publishAction(ctx, action)
		s.publishActionRecordedEvent(ctx, tenantID, action)

		return InterceptResult{
			Action:         action,
			Classification: policy.Reversible,
			Decision:       decision,
			DryRun:         true,
			Reason:         dryRunReason,
		}, nil
	}

	toolResult, forwardErr := forwardFn(ctx)

	saveCtx, cancel := persistContext(ctx)
	defer cancel()

	if forwardErr != nil {
		action, persistErr := s.persistAction(saveCtx, actionRecordParams{
			runID:           runID,
			toolName:        toolName,
			adapterName:     adapterName,
			classification:  policy.Reversible,
			argumentsJSON:   args,
			beforeStateJSON: beforeJSON,
			status:          ActionStatusFailed,
			errorMessage:    null.StringFrom(forwardErr.Error()),
		})
		if persistErr != nil {
			return InterceptResult{}, persistErr
		}

		s.publishAction(saveCtx, action)
		s.publishActionRecordedEvent(saveCtx, tenantID, action)

		return InterceptResult{
			Action:         action,
			Classification: policy.Reversible,
			Decision:       decision,
			Reason:         forwardErr.Error(),
			ToolResult:     toolResult,
			ForwardErr:     forwardErr,
		}, nil
	}

	afterState, afterErr := matchedAdapter.CaptureAfterState(adapter.WithOrgID(saveCtx, tenantID), toolName, args, toolResult)
	if afterErr != nil {
		slog.WarnContext(saveCtx, "capture after-state failed; falling back to raw tool result",
			slog.String("run_id", canonicalRunID),
			slog.String("tool_name", toolName),
			slog.String("adapter_name", adapterName),
			slog.Any("error", afterErr),
		)

		afterState = toolResult
	}

	inversePlan, inverseErr := matchedAdapter.BuildInversePlan(toolName, args, beforeState, afterState)
	if inverseErr != nil {
		slog.WarnContext(saveCtx, "build inverse plan failed; storing action without inverse plan",
			slog.String("run_id", canonicalRunID),
			slog.String("tool_name", toolName),
			slog.String("adapter_name", adapterName),
			slog.Any("error", inverseErr),
		)

		inversePlan = nil
	}

	action, err := s.persistAction(saveCtx, actionRecordParams{
		runID:           runID,
		toolName:        toolName,
		adapterName:     adapterName,
		classification:  policy.Reversible,
		argumentsJSON:   args,
		beforeStateJSON: beforeJSON,
		afterStateJSON:  sanitizeOptionalJSON(afterState),
		inversePlanJSON: sanitizeOptionalJSON(inversePlan),
		status:          ActionStatusExecuted,
	})
	if err != nil {
		return InterceptResult{}, err
	}

	s.publishAction(saveCtx, action)
	s.publishActionRecordedEvent(saveCtx, tenantID, action)

	return InterceptResult{
		Action:         action,
		Classification: policy.Reversible,
		Decision:       decision,
		ToolResult:     toolResult,
	}, nil
}

func (s *JournalService) resolvePolicyEngine(ctx context.Context, tenantID string) (*policy.Engine, error) {
	if s.policies == nil {
		return policy.NewDefault(), nil
	}

	engine, err := s.policies.ActiveEngine(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("resolve active policy engine: %w", err)
	}

	if engine == nil {
		return policy.NewDefault(), nil
	}

	return engine, nil
}

func resolveAdapter(reg *adapter.Registry, toolName string, args json.RawMessage) adapter.ConnectorAdapter {
	if reg != nil {
		if matched := reg.Match(toolName, args); matched != nil {
			return matched
		}
	}

	return adapter.NewGeneric()
}

func (s *JournalService) persistAction(ctx context.Context, p actionRecordParams) (Action, error) {
	actionID, err := newUUID()
	if err != nil {
		return Action{}, err
	}

	var created journalsqlc.Action

	for range maxSeqNumRetries {
		err = s.repo.InTx(ctx, func(q journalsqlc.Querier) error {
			seqNum, txErr := q.NextActionSeqNum(ctx, p.runID)
			if txErr != nil {
				return fmt.Errorf("next action seq num: %w", txErr)
			}

			created, txErr = q.CreateAction(ctx, journalsqlc.CreateActionParams{
				ID:              actionID,
				RunID:           p.runID,
				SeqNum:          seqNum,
				ToolName:        p.toolName,
				AdapterName:     p.adapterName,
				Classification:  string(p.classification),
				ArgumentsJson:   p.argumentsJSON,
				BeforeStateJson: p.beforeStateJSON,
				AfterStateJson:  p.afterStateJSON,
				InversePlanJson: p.inversePlanJSON,
				Status:          p.status,
				ErrorMessage:    p.errorMessage,
			})
			if txErr != nil {
				return fmt.Errorf("create action: %w", txErr)
			}

			return nil
		})
		if err == nil {
			return actionFromRow(created), nil
		}

		if db.IsForeignKeyViolation(err) {
			return Action{}, notFoundError("run not found")
		}

		if !db.IsUniqueViolation(err) {
			return Action{}, err
		}
	}

	return Action{}, fmt.Errorf("persist action after %d seq_num retries: %w", maxSeqNumRetries, err)
}

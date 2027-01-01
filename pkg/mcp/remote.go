package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"

	ingestv1 "github.com/firstaxel/monitoring/gen/ingest/v1"
	"github.com/firstaxel/monitoring/gen/ingest/v1/ingestv1connect"
	journalv1 "github.com/firstaxel/monitoring/gen/journal/v1"
	"github.com/firstaxel/monitoring/pkg/adapter"
	"github.com/firstaxel/monitoring/pkg/middleware"
	"github.com/firstaxel/monitoring/pkg/policy"
	"github.com/firstaxel/monitoring/pkg/service"
)

const (
	defaultRemoteRPCTimeout = 15 * time.Second
	remoteCleanupTimeout    = 5 * time.Second
	remoteDryRunReason      = "dry run: tool call was not forwarded"
)

type cachedRemotePolicy struct {
	version int32
	engine  *policy.Engine
}

// RemoteInterceptor implements Interceptor by fetching effective policies and
// reporting run/action lifecycle events to a remote IngestService while
// executing state snapshots and inverse-plan generation on the local machine.
type RemoteInterceptor struct {
	client        ingestv1connect.IngestServiceClient
	localAdapters *adapter.Registry

	policyMu       sync.RWMutex
	cachedPolicies map[string]cachedRemotePolicy
}

var _ Interceptor = (*RemoteInterceptor)(nil)

// NewRemoteInterceptor constructs a RemoteInterceptor talking to serverURL's
// IngestService using the optional bearer apiKey and HTTP client, running local
// snapshots and inverse-plan generation via localAdapters.
func NewRemoteInterceptor(serverURL, apiKey string, client *http.Client, localAdapters *adapter.Registry) *RemoteInterceptor {
	if client == nil {
		client = &http.Client{Timeout: defaultRemoteRPCTimeout}
	}

	var opts []connect.ClientOption
	if trimmedKey := strings.TrimSpace(apiKey); trimmedKey != "" {
		opts = append(opts, connect.WithInterceptors(NewBearerAuthInterceptor(trimmedKey)))
	}

	baseURL := strings.TrimRight(strings.TrimSpace(serverURL), "/")

	return &RemoteInterceptor{
		client:         ingestv1connect.NewIngestServiceClient(client, baseURL, opts...),
		localAdapters:  localAdapters,
		cachedPolicies: make(map[string]cachedRemotePolicy),
	}
}

// NewBearerAuthInterceptor returns a Connect-Go client interceptor that attaches
// Authorization: Bearer <apiKey> to outbound requests without logging the key.
func NewBearerAuthInterceptor(apiKey string) connect.Interceptor {
	trimmed := strings.TrimSpace(apiKey)

	return &bearerAuthInterceptor{token: trimmed}
}

type bearerAuthInterceptor struct {
	token string
}

func (b *bearerAuthInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		if b.token != "" && req.Header().Get(middleware.HeaderAuthorization) == "" {
			req.Header().Set(middleware.HeaderAuthorization, "Bearer "+b.token)
		}

		return next(ctx, req)
	}
}

func (b *bearerAuthInterceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return func(ctx context.Context, spec connect.Spec) connect.StreamingClientConn {
		conn := next(ctx, spec)
		if b.token != "" && conn.RequestHeader().Get(middleware.HeaderAuthorization) == "" {
			conn.RequestHeader().Set(middleware.HeaderAuthorization, "Bearer "+b.token)
		}

		return conn
	}
}

func (b *bearerAuthInterceptor) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return next
}

// StartRun creates a monitored run on the remote IngestService.
func (r *RemoteInterceptor) StartRun(ctx context.Context, req service.StartRunRequest) (service.Run, error) {
	rpcReq := connect.NewRequest(&ingestv1.StartRunRequest{
		TenantId:      optionalNonEmptyString(req.TenantID),
		ClientName:    req.ClientName,
		TargetCommand: req.TargetCommand,
		DryRun:        req.DryRun,
	})
	setOrgHeader(rpcReq.Header(), req.TenantID)

	resp, err := r.client.StartRun(ctx, rpcReq)
	if err != nil {
		return service.Run{}, fmt.Errorf("remote start run: %w", err)
	}

	return protoRunToService(resp.Msg.GetRun()), nil
}

// CompleteRun transitions an ACTIVE remote run to COMPLETED.
func (r *RemoteInterceptor) CompleteRun(ctx context.Context, tenantID, runID string) (service.Run, error) {
	rpcReq := connect.NewRequest(&ingestv1.CompleteRunRequest{
		TenantId: optionalNonEmptyString(tenantID),
		RunId:    runID,
	})
	setOrgHeader(rpcReq.Header(), tenantID)

	resp, err := r.client.CompleteRun(ctx, rpcReq)
	if err != nil {
		return service.Run{}, fmt.Errorf("remote complete run: %w", err)
	}

	return protoRunToService(resp.Msg.GetRun()), nil
}

// InterceptCall fetches the effective policy from IngestService (failing closed
// when the server is unreachable), runs local pre/post snapshots and inverse
// plan generation, and reports the resulting action via RecordAction.
func (r *RemoteInterceptor) InterceptCall(ctx context.Context, req service.InterceptRequest, forwardFn service.ForwardFunc) (service.InterceptResult, error) {
	toolName := strings.TrimSpace(req.ToolName)
	if toolName == "" {
		return service.InterceptResult{}, errors.New("tool_name is required")
	}

	args, err := normalizeRemoteJSONArgs(req.Arguments)
	if err != nil {
		return service.InterceptResult{}, err
	}

	engine, err := r.fetchEffectivePolicy(ctx, req.TenantID)
	if err != nil {
		reason := fmt.Sprintf("monitoring server unreachable for policy check: %v", err)

		slog.WarnContext(ctx, "failing closed because remote policy check failed",
			slog.String("run_id", req.RunID),
			slog.String("tool_name", toolName),
			slog.Any("error", err),
		)

		return failClosedResult(reason), nil
	}

	decision := engine.Classify(toolName, args)

	activeAdapters := r.localAdapters.ForPolicy(engine.Config())
	matchedAdapter := activeAdapters.Match(toolName, args)
	if matchedAdapter == nil {
		matchedAdapter = adapter.NewGeneric()
	}
	adapterName := matchedAdapter.Name()

	switch decision.Classification {
	case policy.ReadOnly:
		return r.interceptReadOnly(ctx, req.TenantID, req.RunID, toolName, adapterName, args, decision, forwardFn)
	case policy.Reversible:
		return r.interceptReversible(ctx, req.TenantID, req.RunID, toolName, matchedAdapter, args, decision, req.DryRun, forwardFn)
	default:
		return r.interceptIrreversible(ctx, req.TenantID, req.RunID, toolName, adapterName, args, decision), nil
	}
}

func (r *RemoteInterceptor) fetchEffectivePolicy(ctx context.Context, tenantID string) (*policy.Engine, error) {
	cacheKey := strings.TrimSpace(tenantID)

	r.policyMu.RLock()
	cached, hasCached := r.cachedPolicies[cacheKey]
	r.policyMu.RUnlock()

	msg := &ingestv1.GetEffectivePolicyRequest{
		TenantId: optionalNonEmptyString(tenantID),
	}
	if hasCached && cached.version > 0 {
		msg.IfNoneMatchVersion = new(cached.version)
	}

	rpcReq := connect.NewRequest(msg)
	setOrgHeader(rpcReq.Header(), tenantID)

	resp, err := r.client.GetEffectivePolicy(ctx, rpcReq)
	if err != nil {
		return nil, err
	}

	if resp.Msg.GetNotModified() {
		if !hasCached || cached.engine == nil || cached.version <= 0 {
			return nil, errors.New("server returned not_modified without a cached policy")
		}

		return cached.engine, nil
	}

	pbPolicy := resp.Msg.GetPolicy()
	if pbPolicy == nil {
		return nil, errors.New("server returned empty effective policy")
	}

	engine, err := policy.Parse([]byte(pbPolicy.GetConfigJson()))
	if err != nil {
		return nil, fmt.Errorf("parse effective policy: %w", err)
	}

	r.policyMu.Lock()
	if !pbPolicy.GetIsDefault() && pbPolicy.GetVersion() > 0 {
		r.cachedPolicies[cacheKey] = cachedRemotePolicy{
			version: pbPolicy.GetVersion(),
			engine:  engine,
		}
	} else {
		delete(r.cachedPolicies, cacheKey)
	}
	r.policyMu.Unlock()

	return engine, nil
}

func (r *RemoteInterceptor) interceptIrreversible(
	ctx context.Context,
	tenantID string,
	runID string,
	toolName string,
	adapterName string,
	args json.RawMessage,
	decision policy.Decision,
) service.InterceptResult {
	saveCtx, cancel := remotePersistContext(ctx)
	defer cancel()

	action, err := r.recordAction(saveCtx, tenantID, &ingestv1.RecordActionRequest{
		TenantId:       optionalNonEmptyString(tenantID),
		RunId:          runID,
		ToolName:       toolName,
		AdapterName:    adapterName,
		Classification: string(policy.Irreversible),
		ArgumentsJson:  string(args),
		Status:         service.ActionStatusBlocked,
		ErrorMessage:   new(decision.Reason),
	})
	if err != nil {
		slog.WarnContext(saveCtx, "failed to report blocked irreversible action",
			slog.String("run_id", runID),
			slog.String("tool_name", toolName),
			slog.String("adapter_name", adapterName),
			slog.Any("error", err),
		)
	}

	slog.InfoContext(ctx, "blocked irreversible tool call",
		slog.String("run_id", runID),
		slog.String("tool_name", toolName),
		slog.String("adapter_name", adapterName),
		slog.String("reason", decision.Reason),
	)

	return service.InterceptResult{
		Action:         action,
		Classification: policy.Irreversible,
		Decision:       decision,
		Blocked:        true,
		Reason:         decision.Reason,
	}
}

func (r *RemoteInterceptor) interceptReadOnly(
	ctx context.Context,
	tenantID string,
	runID string,
	toolName string,
	adapterName string,
	args json.RawMessage,
	decision policy.Decision,
	forwardFn service.ForwardFunc,
) (service.InterceptResult, error) {
	if forwardFn == nil {
		return service.InterceptResult{}, errors.New("forward function is required")
	}

	toolResult, forwardErr := forwardFn(ctx)

	status := service.ActionStatusExecuted

	var (
		errMsg     *string
		afterState *string
	)

	if forwardErr != nil {
		status = service.ActionStatusFailed
		errMsg = new(forwardErr.Error())
	} else {
		afterState = sanitizeOptionalJSONString(toolResult)
	}

	saveCtx, cancel := remotePersistContext(ctx)
	defer cancel()

	action, err := r.recordAction(saveCtx, tenantID, &ingestv1.RecordActionRequest{
		TenantId:       optionalNonEmptyString(tenantID),
		RunId:          runID,
		ToolName:       toolName,
		AdapterName:    adapterName,
		Classification: string(policy.ReadOnly),
		ArgumentsJson:  string(args),
		AfterStateJson: afterState,
		Status:         status,
		ErrorMessage:   errMsg,
	})
	if err != nil {
		return service.InterceptResult{}, err
	}

	reason := ""
	if forwardErr != nil {
		reason = forwardErr.Error()
	}

	return service.InterceptResult{
		Action:         action,
		Classification: policy.ReadOnly,
		Decision:       decision,
		Reason:         reason,
		ToolResult:     toolResult,
		ForwardErr:     forwardErr,
	}, nil
}

func (r *RemoteInterceptor) interceptReversible(
	ctx context.Context,
	tenantID string,
	runID string,
	toolName string,
	matchedAdapter adapter.ConnectorAdapter,
	args json.RawMessage,
	decision policy.Decision,
	dryRun bool,
	forwardFn service.ForwardFunc,
) (service.InterceptResult, error) {
	adapterName := matchedAdapter.Name()

	if !dryRun && forwardFn == nil {
		return service.InterceptResult{}, errors.New("forward function is required")
	}

	beforeState, err := matchedAdapter.CaptureBeforeState(adapter.WithOrgID(ctx, tenantID), toolName, args)
	if err != nil {
		reason := fmt.Sprintf("capture before-state failed: %v", err)

		saveCtx, cancel := remotePersistContext(ctx)
		defer cancel()

		action, recordErr := r.recordAction(saveCtx, tenantID, &ingestv1.RecordActionRequest{
			TenantId:       optionalNonEmptyString(tenantID),
			RunId:          runID,
			ToolName:       toolName,
			AdapterName:    adapterName,
			Classification: string(policy.Reversible),
			ArgumentsJson:  string(args),
			Status:         service.ActionStatusBlocked,
			ErrorMessage:   new(reason),
		})
		if recordErr != nil {
			slog.WarnContext(saveCtx, "failed to report blocked reversible action",
				slog.String("run_id", runID),
				slog.String("tool_name", toolName),
				slog.String("adapter_name", adapterName),
				slog.Any("error", recordErr),
			)
		}

		slog.WarnContext(ctx, "blocked reversible action after before-state failure",
			slog.String("run_id", runID),
			slog.String("tool_name", toolName),
			slog.String("adapter_name", adapterName),
			slog.Any("error", err),
		)

		return service.InterceptResult{
			Action:         action,
			Classification: policy.Reversible,
			Decision:       decision,
			Blocked:        true,
			Reason:         reason,
		}, nil
	}

	beforeJSON := sanitizeOptionalJSONString(beforeState)

	if dryRun {
		action, recordErr := r.recordAction(ctx, tenantID, &ingestv1.RecordActionRequest{
			TenantId:        optionalNonEmptyString(tenantID),
			RunId:           runID,
			ToolName:        toolName,
			AdapterName:     adapterName,
			Classification:  string(policy.Reversible),
			ArgumentsJson:   string(args),
			BeforeStateJson: beforeJSON,
			Status:          service.ActionStatusDryRun,
		})
		if recordErr != nil {
			return service.InterceptResult{}, recordErr
		}

		return service.InterceptResult{
			Action:         action,
			Classification: policy.Reversible,
			Decision:       decision,
			DryRun:         true,
			Reason:         remoteDryRunReason,
		}, nil
	}

	toolResult, forwardErr := forwardFn(ctx)

	saveCtx, cancel := remotePersistContext(ctx)
	defer cancel()

	if forwardErr != nil {
		action, recordErr := r.recordAction(saveCtx, tenantID, &ingestv1.RecordActionRequest{
			TenantId:        optionalNonEmptyString(tenantID),
			RunId:           runID,
			ToolName:        toolName,
			AdapterName:     adapterName,
			Classification:  string(policy.Reversible),
			ArgumentsJson:   string(args),
			BeforeStateJson: beforeJSON,
			Status:          service.ActionStatusFailed,
			ErrorMessage:    new(forwardErr.Error()),
		})
		if recordErr != nil {
			return service.InterceptResult{}, recordErr
		}

		return service.InterceptResult{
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
			slog.String("run_id", runID),
			slog.String("tool_name", toolName),
			slog.String("adapter_name", adapterName),
			slog.Any("error", afterErr),
		)

		afterState = toolResult
	}

	inversePlan, inverseErr := matchedAdapter.BuildInversePlan(toolName, args, beforeState, afterState)
	if inverseErr != nil {
		slog.WarnContext(saveCtx, "build inverse plan failed; storing action without inverse plan",
			slog.String("run_id", runID),
			slog.String("tool_name", toolName),
			slog.String("adapter_name", adapterName),
			slog.Any("error", inverseErr),
		)

		inversePlan = nil
	}

	action, err := r.recordAction(saveCtx, tenantID, &ingestv1.RecordActionRequest{
		TenantId:        optionalNonEmptyString(tenantID),
		RunId:           runID,
		ToolName:        toolName,
		AdapterName:     adapterName,
		Classification:  string(policy.Reversible),
		ArgumentsJson:   string(args),
		BeforeStateJson: beforeJSON,
		AfterStateJson:  sanitizeOptionalJSONString(afterState),
		InversePlanJson: sanitizeOptionalJSONString(inversePlan),
		Status:          service.ActionStatusExecuted,
	})
	if err != nil {
		return service.InterceptResult{}, err
	}

	return service.InterceptResult{
		Action:         action,
		Classification: policy.Reversible,
		Decision:       decision,
		ToolResult:     toolResult,
	}, nil
}

func (r *RemoteInterceptor) recordAction(ctx context.Context, tenantID string, msg *ingestv1.RecordActionRequest) (service.Action, error) {
	rpcReq := connect.NewRequest(msg)
	setOrgHeader(rpcReq.Header(), tenantID)

	resp, err := r.client.RecordAction(ctx, rpcReq)
	if err != nil {
		return service.Action{}, fmt.Errorf("remote record action: %w", err)
	}

	return protoActionToService(resp.Msg.GetAction()), nil
}

func failClosedResult(reason string) service.InterceptResult {
	return service.InterceptResult{
		Classification: policy.Irreversible,
		Decision: policy.Decision{
			Classification: policy.Irreversible,
			Reason:         reason,
		},
		Blocked: true,
		Reason:  reason,
	}
}

func setOrgHeader(header http.Header, tenantID string) {
	if trimmed := strings.TrimSpace(tenantID); trimmed != "" {
		header.Set(middleware.HeaderOrgID, trimmed)
	}
}

func optionalNonEmptyString(s string) *string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return nil
	}

	return new(trimmed)
}

func normalizeRemoteJSONArgs(raw json.RawMessage) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return json.RawMessage("{}"), nil
	}

	if !json.Valid(trimmed) {
		return nil, errors.New("arguments_json must be valid JSON")
	}

	return bytes.Clone(trimmed), nil
}

func sanitizeOptionalJSONString(raw json.RawMessage) *string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}

	if json.Valid(trimmed) {
		return new(string(trimmed))
	}

	encoded, err := json.Marshal(string(trimmed))
	if err != nil {
		return nil
	}

	return new(string(encoded))
}

func remotePersistContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx.Err() == nil {
		if dl, ok := ctx.Deadline(); !ok || time.Until(dl) >= remoteCleanupTimeout {
			return ctx, func() {}
		}
	}

	return context.WithTimeout(context.WithoutCancel(ctx), remoteCleanupTimeout)
}

func protoRunToService(pb *journalv1.Run) service.Run {
	if pb == nil {
		return service.Run{}
	}

	var createdAt time.Time
	if pb.GetCreatedAt() != nil {
		createdAt = pb.GetCreatedAt().AsTime()
	}

	return service.Run{
		ID:                pb.GetId(),
		TenantID:          pb.GetTenantId(),
		ClientName:        pb.GetClientName(),
		TargetCommand:     pb.GetTargetCommand(),
		DryRun:            pb.GetDryRun(),
		Status:            pb.GetStatus(),
		CreatedAt:         createdAt,
		TotalActions:      pb.GetTotalActions(),
		ReversibleActions: pb.GetReversibleActions(),
		BlockedActions:    pb.GetBlockedActions(),
		RolledBackActions: pb.GetRolledBackActions(),
	}
}

func protoActionToService(pb *journalv1.Action) service.Action {
	if pb == nil {
		return service.Action{}
	}

	var createdAt time.Time
	if pb.GetCreatedAt() != nil {
		createdAt = pb.GetCreatedAt().AsTime()
	}

	var rolledBackAt *time.Time
	if pb.GetRolledBackAt() != nil {
		rolledBackAt = new(pb.GetRolledBackAt().AsTime())
	}

	var errMsg *string
	if pb.ErrorMessage != nil {
		errMsg = new(*pb.ErrorMessage)
	}

	var beforeState, afterState, inversePlan json.RawMessage
	if pb.BeforeStateJson != nil {
		beforeState = json.RawMessage(*pb.BeforeStateJson)
	}
	if pb.AfterStateJson != nil {
		afterState = json.RawMessage(*pb.AfterStateJson)
	}
	if pb.InversePlanJson != nil {
		inversePlan = json.RawMessage(*pb.InversePlanJson)
	}

	return service.Action{
		ID:              pb.GetId(),
		RunID:           pb.GetRunId(),
		SeqNum:          pb.GetSeqNum(),
		ToolName:        pb.GetToolName(),
		AdapterName:     pb.GetAdapterName(),
		Classification:  pb.GetClassification(),
		ArgumentsJSON:   json.RawMessage(pb.GetArgumentsJson()),
		BeforeStateJSON: beforeState,
		AfterStateJSON:  afterState,
		InversePlanJSON: inversePlan,
		Status:          pb.GetStatus(),
		ErrorMessage:    errMsg,
		CreatedAt:       createdAt,
		RolledBackAt:    rolledBackAt,
	}
}

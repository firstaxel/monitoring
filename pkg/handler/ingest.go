package handler

import (
	"context"
	"encoding/json"

	"connectrpc.com/connect"

	ingestv1 "github.com/firstaxel/monitoring/gen/ingest/v1"
	"github.com/firstaxel/monitoring/gen/ingest/v1/ingestv1connect"
	journalv1 "github.com/firstaxel/monitoring/gen/journal/v1"
	"github.com/firstaxel/monitoring/pkg/service"
)

// IngestPolicyService defines the policy lookup operation required by IngestHandler.
type IngestPolicyService interface {
	GetPolicy(ctx context.Context, tenantID string) (service.Policy, error)
}

// IngestJournalService defines the run ingest and remote rollback coordination
// operations required by IngestHandler.
type IngestJournalService interface {
	StartRun(ctx context.Context, req service.StartRunRequest) (service.Run, error)
	RecordRemoteAction(ctx context.Context, req service.RecordRemoteActionRequest) (service.Action, error)
	CompleteRun(ctx context.Context, tenantID, runID string) (service.Run, error)
	BeginRemoteRollback(ctx context.Context, req service.BeginRemoteRollbackRequest) (service.BeginRemoteRollbackResult, error)
	ReportRemoteRollbackStep(ctx context.Context, req service.ReportRemoteRollbackStepRequest) (service.ReportRemoteRollbackStepResult, error)
	FinishRemoteRollback(ctx context.Context, req service.FinishRemoteRollbackRequest) (service.RollbackResult, error)
}

// IngestHandler implements ingest.v1.IngestService over Connect-Go.
type IngestHandler struct {
	policies        IngestPolicyService
	journal         IngestJournalService
	defaultTenantID string
}

var (
	_ ingestv1connect.IngestServiceHandler = (*IngestHandler)(nil)
	_ IngestPolicyService                  = (*service.PolicyService)(nil)
	_ IngestJournalService                 = (*service.JournalService)(nil)
)

// NewIngestHandler creates an IngestHandler backed by policies and journal with
// the given default tenant ID.
func NewIngestHandler(policies IngestPolicyService, journal IngestJournalService, defaultTenantID string) *IngestHandler {
	return &IngestHandler{
		policies:        policies,
		journal:         journal,
		defaultTenantID: defaultTenantID,
	}
}

// GetEffectivePolicy returns the tenant's active policy configuration, honoring
// if_none_match_version to avoid resending unchanged policies.
func (h *IngestHandler) GetEffectivePolicy(
	ctx context.Context,
	req *connect.Request[ingestv1.GetEffectivePolicyRequest],
) (*connect.Response[ingestv1.GetEffectivePolicyResponse], error) {
	tenantID, err := resolveTenantID(ctx, req.Msg.TenantId, h.defaultTenantID)
	if err != nil {
		return nil, err
	}

	pol, err := h.policies.GetPolicy(ctx, tenantID)
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	if req.Msg.IfNoneMatchVersion != nil && !pol.IsDefault && pol.Version > 0 && pol.Version == *req.Msg.IfNoneMatchVersion {
		return connect.NewResponse(&ingestv1.GetEffectivePolicyResponse{
			NotModified: true,
			Version:     pol.Version,
		}), nil
	}

	return connect.NewResponse(&ingestv1.GetEffectivePolicyResponse{
		NotModified: false,
		Policy:      policyToProto(pol),
		Version:     pol.Version,
	}), nil
}

// StartRun creates a new monitored run for a remote proxy client.
func (h *IngestHandler) StartRun(
	ctx context.Context,
	req *connect.Request[ingestv1.StartRunRequest],
) (*connect.Response[ingestv1.StartRunResponse], error) {
	tenantID, err := resolveTenantID(ctx, req.Msg.TenantId, h.defaultTenantID)
	if err != nil {
		return nil, err
	}

	run, err := h.journal.StartRun(ctx, service.StartRunRequest{
		TenantID:      tenantID,
		ClientName:    req.Msg.GetClientName(),
		TargetCommand: req.Msg.GetTargetCommand(),
		DryRun:        req.Msg.GetDryRun(),
	})
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(&ingestv1.StartRunResponse{
		Run: runToProto(run),
	}), nil
}

// RecordAction persists a tool call intercepted by a remote proxy client.
func (h *IngestHandler) RecordAction(
	ctx context.Context,
	req *connect.Request[ingestv1.RecordActionRequest],
) (*connect.Response[ingestv1.RecordActionResponse], error) {
	tenantID, err := resolveTenantID(ctx, req.Msg.TenantId, h.defaultTenantID)
	if err != nil {
		return nil, err
	}

	action, err := h.journal.RecordRemoteAction(ctx, service.RecordRemoteActionRequest{
		TenantID:        tenantID,
		RunID:           req.Msg.GetRunId(),
		ToolName:        req.Msg.GetToolName(),
		AdapterName:     req.Msg.GetAdapterName(),
		Classification:  req.Msg.GetClassification(),
		ArgumentsJSON:   json.RawMessage(req.Msg.GetArgumentsJson()),
		BeforeStateJSON: optionalJSONRaw(req.Msg.BeforeStateJson),
		AfterStateJSON:  optionalJSONRaw(req.Msg.AfterStateJson),
		InversePlanJSON: optionalJSONRaw(req.Msg.InversePlanJson),
		Status:          req.Msg.GetStatus(),
		ErrorMessage:    cloneStringPtr(req.Msg.ErrorMessage),
	})
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(&ingestv1.RecordActionResponse{
		Action: actionToProto(action),
	}), nil
}

// CompleteRun transitions an ACTIVE remote run to COMPLETED.
func (h *IngestHandler) CompleteRun(
	ctx context.Context,
	req *connect.Request[ingestv1.CompleteRunRequest],
) (*connect.Response[ingestv1.CompleteRunResponse], error) {
	tenantID, err := resolveTenantID(ctx, req.Msg.TenantId, h.defaultTenantID)
	if err != nil {
		return nil, err
	}

	run, err := h.journal.CompleteRun(ctx, tenantID, req.Msg.GetRunId())
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(&ingestv1.CompleteRunResponse{
		Run: runToProto(run),
	}), nil
}

// BeginRollback acquires a rollback lease for a run and returns ordered
// candidates so the CLI can execute local inverse plans.
func (h *IngestHandler) BeginRollback(
	ctx context.Context,
	req *connect.Request[ingestv1.BeginRollbackRequest],
) (*connect.Response[ingestv1.BeginRollbackResponse], error) {
	tenantID, err := resolveTenantID(ctx, req.Msg.TenantId, h.defaultTenantID)
	if err != nil {
		return nil, err
	}

	pol, err := h.policies.GetPolicy(ctx, tenantID)
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	var targetSeq *int32
	if req.Msg.TargetSeqNum != nil {
		targetSeq = new(*req.Msg.TargetSeqNum)
	}

	res, err := h.journal.BeginRemoteRollback(ctx, service.BeginRemoteRollbackRequest{
		TenantID:  tenantID,
		RunID:     req.Msg.GetRunId(),
		TargetSeq: targetSeq,
	})
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	pbCandidates := make([]*journalv1.Action, 0, len(res.Candidates))
	for _, a := range res.Candidates {
		pbCandidates = append(pbCandidates, actionToProto(a))
	}

	return connect.NewResponse(&ingestv1.BeginRollbackResponse{
		LeaseToken:     res.LeaseToken,
		RunId:          res.RunID,
		RunStatus:      res.RunStatus,
		Candidates:     pbCandidates,
		LeaseExpiresAt: optionalTimestamp(res.LeaseExpiresAt),
		Policy:         policyToProto(pol),
	}), nil
}

// ReportRollbackStep records the result of a single local rollback step under
// an active rollback lease and refreshes the lease expiration.
func (h *IngestHandler) ReportRollbackStep(
	ctx context.Context,
	req *connect.Request[ingestv1.ReportRollbackStepRequest],
) (*connect.Response[ingestv1.ReportRollbackStepResponse], error) {
	tenantID, err := resolveTenantID(ctx, req.Msg.TenantId, h.defaultTenantID)
	if err != nil {
		return nil, err
	}

	res, err := h.journal.ReportRemoteRollbackStep(ctx, service.ReportRemoteRollbackStepRequest{
		TenantID:     tenantID,
		RunID:        req.Msg.GetRunId(),
		LeaseToken:   req.Msg.GetLeaseToken(),
		ActionID:     req.Msg.GetActionId(),
		Status:       req.Msg.GetStatus(),
		ErrorMessage: cloneStringPtr(req.Msg.ErrorMessage),
	})
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(&ingestv1.ReportRollbackStepResponse{
		Step: &journalv1.RollbackStepResult{
			ActionId:     res.Step.ActionID,
			SeqNum:       res.Step.SeqNum,
			ToolName:     res.Step.ToolName,
			AdapterName:  res.Step.AdapterName,
			Status:       res.Step.Status,
			ErrorMessage: cloneStringPtr(res.Step.ErrorMessage),
		},
		LeaseExpiresAt: optionalTimestamp(res.LeaseExpiresAt),
	}), nil
}

// FinishRollback finalizes run status for a coordinated remote rollback and
// releases the server's advisory lock.
func (h *IngestHandler) FinishRollback(
	ctx context.Context,
	req *connect.Request[ingestv1.FinishRollbackRequest],
) (*connect.Response[ingestv1.FinishRollbackResponse], error) {
	tenantID, err := resolveTenantID(ctx, req.Msg.TenantId, h.defaultTenantID)
	if err != nil {
		return nil, err
	}

	res, err := h.journal.FinishRemoteRollback(ctx, service.FinishRemoteRollbackRequest{
		TenantID:     tenantID,
		RunID:        req.Msg.GetRunId(),
		LeaseToken:   req.Msg.GetLeaseToken(),
		Aborted:      req.Msg.GetAborted(),
		ErrorMessage: cloneStringPtr(req.Msg.ErrorMessage),
	})
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(&ingestv1.FinishRollbackResponse{
		RunId:           res.RunID,
		RunStatus:       res.RunStatus,
		RolledBackCount: res.RolledBackCount,
		SkippedCount:    res.SkippedCount,
		ErrorMessage:    cloneStringPtr(res.ErrorMessage),
	}), nil
}

func optionalJSONRaw(raw *string) json.RawMessage {
	if raw == nil {
		return nil
	}

	return json.RawMessage(*raw)
}

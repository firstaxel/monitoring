package handler

import (
	"context"
	"errors"
	"time"

	"connectrpc.com/connect"

	journalv1 "github.com/firstaxel/monitoring/gen/journal/v1"
	"github.com/firstaxel/monitoring/gen/journal/v1/journalv1connect"
	"github.com/firstaxel/monitoring/pkg/adapter"
	"github.com/firstaxel/monitoring/pkg/service"
)

// JournalService defines the journal and rollback operations required by JournalHandler.
type JournalService interface {
	ListRuns(ctx context.Context, tenantID string, limit, offset int32) ([]service.Run, error)
	GetRun(ctx context.Context, tenantID, runID string) (service.Run, error)
	ListActions(ctx context.Context, tenantID, runID string) ([]service.Action, error)
	SubscribeRun(ctx context.Context, tenantID, runID string) (<-chan service.RunEvent, func(), error)
	RollbackRun(ctx context.Context, tenantID, runID string) (service.RollbackResult, error)
	RollbackToSeq(ctx context.Context, tenantID, runID string, targetSeq int32) (service.RollbackResult, error)
	GetDashboardStats(ctx context.Context, tenantID string) (service.DashboardStats, error)
	ListAdapters() []adapter.Info
}

// StreamMetrics tracks active streaming RPC connections on JournalHandler.
type StreamMetrics interface {
	IncActiveStreams()
	DecActiveStreams()
}

// JournalHandlerOption configures optional behavior on JournalHandler.
type JournalHandlerOption func(*JournalHandler)

// WithStreamMetrics installs an optional StreamMetrics gauge tracker for
// WatchRun streams.
func WithStreamMetrics(metrics StreamMetrics) JournalHandlerOption {
	return func(h *JournalHandler) {
		h.streamMetrics = metrics
	}
}

// JournalHandler implements journal.v1.RunService over Connect-Go.
type JournalHandler struct {
	svc             JournalService
	defaultTenantID string
	streamMetrics   StreamMetrics
}

var (
	_ journalv1connect.RunServiceHandler = (*JournalHandler)(nil)
	_ JournalService                     = (*service.JournalService)(nil)
)

// NewJournalHandler creates a JournalHandler backed by svc with the given default tenant ID.
func NewJournalHandler(svc JournalService, defaultTenantID string, opts ...JournalHandlerOption) *JournalHandler {
	h := &JournalHandler{
		svc:             svc,
		defaultTenantID: defaultTenantID,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(h)
		}
	}

	return h
}

// ListRuns returns paginated runs with action summary counts.
func (h *JournalHandler) ListRuns(
	ctx context.Context,
	req *connect.Request[journalv1.ListRunsRequest],
) (*connect.Response[journalv1.ListRunsResponse], error) {
	tenantID, err := resolveTenantID(ctx, req.Msg.TenantId, h.defaultTenantID)
	if err != nil {
		return nil, err
	}

	runs, err := h.svc.ListRuns(ctx, tenantID, req.Msg.GetLimit(), req.Msg.GetOffset())
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	pbRuns := make([]*journalv1.Run, 0, len(runs))
	for _, r := range runs {
		pbRuns = append(pbRuns, runToProto(r))
	}

	return connect.NewResponse(&journalv1.ListRunsResponse{
		Runs: pbRuns,
	}), nil
}

// GetRun returns a single run belonging to the requested or default tenant.
func (h *JournalHandler) GetRun(
	ctx context.Context,
	req *connect.Request[journalv1.GetRunRequest],
) (*connect.Response[journalv1.GetRunResponse], error) {
	tenantID, err := resolveTenantID(ctx, req.Msg.TenantId, h.defaultTenantID)
	if err != nil {
		return nil, err
	}

	run, err := h.svc.GetRun(ctx, tenantID, req.Msg.GetRunId())
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(&journalv1.GetRunResponse{
		Run: runToProto(run),
	}), nil
}

// ListActions returns the ordered action journal for a run.
func (h *JournalHandler) ListActions(
	ctx context.Context,
	req *connect.Request[journalv1.ListActionsRequest],
) (*connect.Response[journalv1.ListActionsResponse], error) {
	tenantID, err := resolveTenantID(ctx, req.Msg.TenantId, h.defaultTenantID)
	if err != nil {
		return nil, err
	}

	actions, err := h.svc.ListActions(ctx, tenantID, req.Msg.GetRunId())
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	pbActions := make([]*journalv1.Action, 0, len(actions))
	for _, a := range actions {
		pbActions = append(pbActions, actionToProto(a))
	}

	return connect.NewResponse(&journalv1.ListActionsResponse{
		Actions: pbActions,
	}), nil
}

// WatchRun streams live action and run status updates until the subscription
// closes or the client disconnects.
func (h *JournalHandler) WatchRun(
	ctx context.Context,
	req *connect.Request[journalv1.WatchRunRequest],
	stream *connect.ServerStream[journalv1.WatchRunResponse],
) error {
	tenantID, err := resolveTenantID(ctx, req.Msg.TenantId, h.defaultTenantID)
	if err != nil {
		return err
	}
	runID := req.Msg.GetRunId()

	events, unsubscribe, err := h.svc.SubscribeRun(ctx, tenantID, runID)
	if err != nil {
		return toConnectError(ctx, err)
	}
	defer unsubscribe()

	if h.streamMetrics != nil {
		h.streamMetrics.IncActiveStreams()
		defer h.streamMetrics.DecActiveStreams()
	}

	// Emit the current run snapshot immediately after subscribing so HTTP
	// response headers flush right away and Connect/gRPC clients do not block
	// waiting for the first live mutation event.
	initialRun, err := h.svc.GetRun(ctx, tenantID, runID)
	if err != nil {
		return toConnectError(ctx, err)
	}

	if sendErr := stream.Send(watchRunEventToProto(service.RunEvent{
		Run:        &initialRun,
		OccurredAt: time.Now().UTC(),
	})); sendErr != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(sendErr, context.DeadlineExceeded) {
			return toConnectError(ctx, context.DeadlineExceeded)
		}

		if errors.Is(ctx.Err(), context.Canceled) || errors.Is(sendErr, context.Canceled) {
			return nil
		}

		return toConnectError(ctx, sendErr)
	}

	for {
		select {
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return toConnectError(ctx, ctx.Err())
			}

			return nil
		case ev, ok := <-events:
			if !ok {
				if errors.Is(ctx.Err(), context.DeadlineExceeded) {
					return toConnectError(ctx, ctx.Err())
				}

				return nil
			}

			msg := watchRunEventToProto(ev)
			if msg == nil {
				continue
			}

			sendErr := stream.Send(msg)
			if sendErr == nil {
				continue
			}

			if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(sendErr, context.DeadlineExceeded) {
				return toConnectError(ctx, context.DeadlineExceeded)
			}

			if errors.Is(ctx.Err(), context.Canceled) || errors.Is(sendErr, context.Canceled) {
				return nil
			}

			return toConnectError(ctx, sendErr)
		}
	}
}

// RollbackRun executes inverse plans in reverse sequence order for all eligible
// actions in a run.
func (h *JournalHandler) RollbackRun(
	ctx context.Context,
	req *connect.Request[journalv1.RollbackRunRequest],
) (*connect.Response[journalv1.RollbackResponse], error) {
	tenantID, err := resolveTenantID(ctx, req.Msg.TenantId, h.defaultTenantID)
	if err != nil {
		return nil, err
	}

	result, err := h.svc.RollbackRun(ctx, tenantID, req.Msg.GetRunId())
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(rollbackResultToProto(result)), nil
}

// RollbackToSeq executes inverse plans in reverse sequence order for eligible
// actions with seq_num greater than target_seq_num.
func (h *JournalHandler) RollbackToSeq(
	ctx context.Context,
	req *connect.Request[journalv1.RollbackToSeqRequest],
) (*connect.Response[journalv1.RollbackResponse], error) {
	tenantID, err := resolveTenantID(ctx, req.Msg.TenantId, h.defaultTenantID)
	if err != nil {
		return nil, err
	}

	result, err := h.svc.RollbackToSeq(ctx, tenantID, req.Msg.GetRunId(), req.Msg.GetTargetSeqNum())
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(rollbackResultToProto(result)), nil
}

// GetDashboardStats returns aggregated dashboard overview metrics for a tenant.
func (h *JournalHandler) GetDashboardStats(
	ctx context.Context,
	req *connect.Request[journalv1.GetDashboardStatsRequest],
) (*connect.Response[journalv1.GetDashboardStatsResponse], error) {
	tenantID, err := resolveTenantID(ctx, req.Msg.TenantId, h.defaultTenantID)
	if err != nil {
		return nil, err
	}

	stats, err := h.svc.GetDashboardStats(ctx, tenantID)
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(&journalv1.GetDashboardStatsResponse{
		ActiveRuns:        stats.ActiveRuns,
		BlockedActions:    stats.BlockedActions,
		ReversibleWrites:  stats.ReversibleWrites,
		RolledBackActions: stats.RolledBackActions,
	}), nil
}

// ListAdapters returns metadata for all registered connector adapters.
func (h *JournalHandler) ListAdapters(
	_ context.Context,
	_ *connect.Request[journalv1.ListAdaptersRequest],
) (*connect.Response[journalv1.ListAdaptersResponse], error) {
	infos := h.svc.ListAdapters()

	pbAdapters := make([]*journalv1.AdapterInfo, 0, len(infos))
	for _, info := range infos {
		pbAdapters = append(pbAdapters, &journalv1.AdapterInfo{
			Name:        info.Name,
			Active:      info.Enabled,
			Description: info.Description,
		})
	}

	return connect.NewResponse(&journalv1.ListAdaptersResponse{
		Adapters: pbAdapters,
	}), nil
}

func runToProto(r service.Run) *journalv1.Run {
	return &journalv1.Run{
		Id:                r.ID,
		TenantId:          r.TenantID,
		ClientName:        r.ClientName,
		TargetCommand:     r.TargetCommand,
		DryRun:            r.DryRun,
		Status:            r.Status,
		CreatedAt:         optionalTimestamp(r.CreatedAt),
		TotalActions:      r.TotalActions,
		ReversibleActions: r.ReversibleActions,
		BlockedActions:    r.BlockedActions,
		RolledBackActions: r.RolledBackActions,
	}
}

func actionToProto(a service.Action) *journalv1.Action {
	return &journalv1.Action{
		Id:              a.ID,
		RunId:           a.RunID,
		SeqNum:          a.SeqNum,
		ToolName:        a.ToolName,
		AdapterName:     a.AdapterName,
		Classification:  a.Classification,
		ArgumentsJson:   string(a.ArgumentsJSON),
		BeforeStateJson: optionalJSONString(a.BeforeStateJSON),
		AfterStateJson:  optionalJSONString(a.AfterStateJSON),
		InversePlanJson: optionalJSONString(a.InversePlanJSON),
		Status:          a.Status,
		ErrorMessage:    cloneStringPtr(a.ErrorMessage),
		CreatedAt:       optionalTimestamp(a.CreatedAt),
		RolledBackAt:    optionalTimestampPtr(a.RolledBackAt),
	}
}

func watchRunEventToProto(ev service.RunEvent) *journalv1.WatchRunResponse {
	resp := &journalv1.WatchRunResponse{
		OccurredAt: optionalTimestamp(ev.OccurredAt),
	}

	switch {
	case ev.Action != nil:
		resp.Event = &journalv1.WatchRunResponse_Action{
			Action: actionToProto(*ev.Action),
		}
	case ev.Run != nil:
		resp.Event = &journalv1.WatchRunResponse_Run{
			Run: runToProto(*ev.Run),
		}
	default:
		return nil
	}

	return resp
}

func rollbackResultToProto(r service.RollbackResult) *journalv1.RollbackResponse {
	steps := make([]*journalv1.RollbackStepResult, 0, len(r.Steps))
	for _, s := range r.Steps {
		steps = append(steps, &journalv1.RollbackStepResult{
			ActionId:     s.ActionID,
			SeqNum:       s.SeqNum,
			ToolName:     s.ToolName,
			AdapterName:  s.AdapterName,
			Status:       s.Status,
			ErrorMessage: cloneStringPtr(s.ErrorMessage),
		})
	}

	return &journalv1.RollbackResponse{
		RunId:           r.RunID,
		RunStatus:       r.RunStatus,
		RolledBackCount: r.RolledBackCount,
		SkippedCount:    r.SkippedCount,
		Steps:           steps,
		ErrorMessage:    cloneStringPtr(r.ErrorMessage),
	}
}

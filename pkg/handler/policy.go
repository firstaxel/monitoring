package handler

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"connectrpc.com/connect"

	policyv1 "github.com/firstaxel/monitoring/gen/policy/v1"
	"github.com/firstaxel/monitoring/gen/policy/v1/policyv1connect"
	"github.com/firstaxel/monitoring/pkg/service"
)

// PolicyService defines the policy business operations required by PolicyHandler.
type PolicyService interface {
	GetPolicy(ctx context.Context, tenantID string) (service.Policy, error)
	UpdatePolicy(ctx context.Context, req service.UpdatePolicyRequest) (service.Policy, error)
	TestPolicy(ctx context.Context, req service.TestPolicyRequest) (service.TestPolicyResult, error)
	ListPolicyVersions(ctx context.Context, tenantID string, limit int32) ([]service.PolicyVersion, error)
	ResolveConnectorSecret(ctx context.Context, orgID, name string) (string, error)
}

// PolicyHandler implements policy.v1.PolicyService over Connect-Go.
type PolicyHandler struct {
	svc             PolicyService
	defaultTenantID string
}

var (
	_ policyv1connect.PolicyServiceHandler = (*PolicyHandler)(nil)
	_ PolicyService                        = (*service.PolicyService)(nil)
)

// NewPolicyHandler creates a PolicyHandler backed by svc with the given default tenant ID.
func NewPolicyHandler(svc PolicyService, defaultTenantID string) *PolicyHandler {
	return &PolicyHandler{
		svc:             svc,
		defaultTenantID: defaultTenantID,
	}
}

// GetPolicy returns the active policy configuration for the requested or default tenant.
func (h *PolicyHandler) GetPolicy(
	ctx context.Context,
	req *connect.Request[policyv1.GetPolicyRequest],
) (*connect.Response[policyv1.GetPolicyResponse], error) {
	tenantID, err := resolveTenantID(ctx, req.Msg.TenantId, h.defaultTenantID)
	if err != nil {
		return nil, err
	}

	pol, err := h.svc.GetPolicy(ctx, tenantID)
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(&policyv1.GetPolicyResponse{
		Policy: policyToProto(pol),
	}), nil
}

// UpdatePolicy validates and stores an updated policy configuration for a tenant.
func (h *PolicyHandler) UpdatePolicy(
	ctx context.Context,
	req *connect.Request[policyv1.UpdatePolicyRequest],
) (*connect.Response[policyv1.UpdatePolicyResponse], error) {
	tenantID, err := resolveTenantID(ctx, req.Msg.TenantId, h.defaultTenantID)
	if err != nil {
		return nil, err
	}

	pol, err := h.svc.UpdatePolicy(ctx, service.UpdatePolicyRequest{
		TenantID:   tenantID,
		ConfigJSON: json.RawMessage(req.Msg.GetConfigJson()),
		ChangeNote: cloneStringPtr(req.Msg.ChangeNote),
	})
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(&policyv1.UpdatePolicyResponse{
		Policy: policyToProto(pol),
	}), nil
}

// TestPolicy classifies a hypothetical tool call against a tenant's active or draft policy.
func (h *PolicyHandler) TestPolicy(
	ctx context.Context,
	req *connect.Request[policyv1.TestPolicyRequest],
) (*connect.Response[policyv1.TestPolicyResponse], error) {
	tenantID, err := resolveTenantID(ctx, req.Msg.TenantId, h.defaultTenantID)
	if err != nil {
		return nil, err
	}

	var draftConfig json.RawMessage
	if req.Msg.ConfigJson != nil {
		draftConfig = json.RawMessage(*req.Msg.ConfigJson)
	}

	result, err := h.svc.TestPolicy(ctx, service.TestPolicyRequest{
		TenantID:      tenantID,
		ToolName:      req.Msg.GetToolName(),
		ArgumentsJSON: json.RawMessage(req.Msg.GetArgumentsJson()),
		ConfigJSON:    draftConfig,
	})
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(&policyv1.TestPolicyResponse{
		Classification: result.Classification,
		Reason:         result.Reason,
		MatchedRule:    result.MatchedRule,
		MatchedAdapter: result.MatchedAdapter,
	}), nil
}

// ListPolicyVersions returns historical policy versions for the requested or default tenant.
func (h *PolicyHandler) ListPolicyVersions(
	ctx context.Context,
	req *connect.Request[policyv1.ListPolicyVersionsRequest],
) (*connect.Response[policyv1.ListPolicyVersionsResponse], error) {
	tenantID, err := resolveTenantID(ctx, req.Msg.TenantId, h.defaultTenantID)
	if err != nil {
		return nil, err
	}

	versions, err := h.svc.ListPolicyVersions(ctx, tenantID, req.Msg.GetLimit())
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	pbVersions := make([]*policyv1.PolicyVersion, 0, len(versions))
	for _, v := range versions {
		pbVersions = append(pbVersions, policyVersionToProto(v))
	}

	return connect.NewResponse(&policyv1.ListPolicyVersionsResponse{
		Versions: pbVersions,
	}), nil
}

// ResolveConnectorSecret decrypts and returns a named connector secret for
// internal callers such as cmd/journal. It is protected by
// InternalAuthInterceptor and excluded from gateway DefaultRPCPolicies.
func (h *PolicyHandler) ResolveConnectorSecret(
	ctx context.Context,
	req *connect.Request[policyv1.ResolveConnectorSecretRequest],
) (*connect.Response[policyv1.ResolveConnectorSecretResponse], error) {
	rawOrgID := strings.TrimSpace(req.Msg.GetOrgId())
	if rawOrgID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("org_id is required"))
	}

	orgID, err := requireOrgID(ctx, new(rawOrgID))
	if err != nil {
		return nil, err
	}

	name := strings.TrimSpace(req.Msg.GetName())
	if name == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("name is required"))
	}

	value, err := h.svc.ResolveConnectorSecret(ctx, orgID, name)
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(&policyv1.ResolveConnectorSecretResponse{
		Value: value,
	}), nil
}

func policyToProto(p service.Policy) *policyv1.Policy {
	return &policyv1.Policy{
		TenantId:   p.TenantID,
		ConfigJson: string(p.ConfigJSON),
		Version:    p.Version,
		UpdatedAt:  optionalTimestamp(p.UpdatedAt),
		IsDefault:  p.IsDefault,
	}
}

func policyVersionToProto(v service.PolicyVersion) *policyv1.PolicyVersion {
	return &policyv1.PolicyVersion{
		Id:         v.ID,
		TenantId:   v.TenantID,
		Version:    v.Version,
		ConfigJson: string(v.ConfigJSON),
		ChangeNote: cloneStringPtr(v.ChangeNote),
		CreatedAt:  optionalTimestamp(v.CreatedAt),
	}
}

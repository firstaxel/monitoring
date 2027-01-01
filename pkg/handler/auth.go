package handler

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"

	"connectrpc.com/connect"

	authv1 "github.com/firstaxel/monitoring/gen/auth/v1"
	"github.com/firstaxel/monitoring/gen/auth/v1/authv1connect"
	"github.com/firstaxel/monitoring/pkg/middleware"
	"github.com/firstaxel/monitoring/pkg/service"
)

// AuthService defines the authentication, organization, membership, and API key
// operations required by AuthHandler.
type AuthService interface {
	Register(ctx context.Context, req service.RegisterRequest) (service.RegisterResult, error)
	Login(ctx context.Context, req service.LoginRequest) (service.LoginResult, error)
	RefreshToken(ctx context.Context, req service.RefreshTokenRequest) (service.AuthTokens, error)
	Logout(ctx context.Context, req service.LogoutRequest) error
	OAuthCallback(ctx context.Context, req service.OAuthCallbackRequest) (service.OAuthCallbackResult, error)
	VerifyEmail(ctx context.Context, token string) (service.User, error)
	CreateOrg(ctx context.Context, req service.CreateOrgRequest) (service.CreateOrgResult, error)
	ListOrgs(ctx context.Context, userID string) ([]service.OrganizationMembership, error)
	InviteMember(ctx context.Context, req service.InviteMemberRequest) (service.InviteMemberResult, error)
	AcceptInvitation(ctx context.Context, req service.AcceptInvitationRequest) (service.AcceptInvitationResult, error)
	UpdateMemberRole(ctx context.Context, req service.UpdateMemberRoleRequest) (service.Membership, error)
	RemoveMember(ctx context.Context, req service.RemoveMemberRequest) error
	CreateAPIKey(ctx context.Context, req service.CreateAPIKeyRequest) (service.CreateAPIKeyResult, error)
	ListAPIKeys(ctx context.Context, orgID string) ([]service.APIKey, error)
	RevokeAPIKey(ctx context.Context, req service.RevokeAPIKeyRequest) (service.APIKey, error)
	StartDeviceAuth(ctx context.Context, clientName string) (service.StartDeviceAuthResult, error)
	ApproveDeviceAuth(ctx context.Context, req service.ApproveDeviceAuthRequest) (service.ApproveDeviceAuthResult, error)
	PollDeviceAuth(ctx context.Context, deviceCode string) (service.PollDeviceAuthResult, error)
	AuthenticateBearer(ctx context.Context, token, requestedOrgID string) (service.AuthPrincipal, error)
	CountOrgMembers(ctx context.Context, orgID string) (int64, error)
}

// AuthHandler implements auth.v1.AuthService over Connect-Go.
type AuthHandler struct {
	svc AuthService
}

var (
	_ authv1connect.AuthServiceHandler = (*AuthHandler)(nil)
	_ AuthService                      = (*service.AuthService)(nil)
)

// NewAuthHandler creates an AuthHandler backed by svc.
func NewAuthHandler(svc AuthService) *AuthHandler {
	return &AuthHandler{svc: svc}
}

// Register creates a user account, default organization, and active session.
func (h *AuthHandler) Register(
	ctx context.Context,
	req *connect.Request[authv1.RegisterRequest],
) (*connect.Response[authv1.RegisterResponse], error) {
	result, err := h.svc.Register(ctx, service.RegisterRequest{
		Email:     req.Msg.GetEmail(),
		Password:  req.Msg.GetPassword(),
		Name:      req.Msg.GetName(),
		OrgName:   req.Msg.GetOrgName(),
		UserAgent: req.Header().Get("User-Agent"),
		IPAddress: clientIPFromPeer(req.Peer().Addr),
	})
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(&authv1.RegisterResponse{
		User:         userToProto(result.User),
		Organization: organizationToProto(result.Organization),
		Tokens:       authTokensToProto(result.Tokens),
	}), nil
}

// Login authenticates an email/password account and returns tokens and memberships.
func (h *AuthHandler) Login(
	ctx context.Context,
	req *connect.Request[authv1.LoginRequest],
) (*connect.Response[authv1.LoginResponse], error) {
	result, err := h.svc.Login(ctx, service.LoginRequest{
		Email:     req.Msg.GetEmail(),
		Password:  req.Msg.GetPassword(),
		UserAgent: req.Header().Get("User-Agent"),
		IPAddress: clientIPFromPeer(req.Peer().Addr),
	})
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(&authv1.LoginResponse{
		User:          userToProto(result.User),
		Tokens:        authTokensToProto(result.Tokens),
		Organizations: orgMembershipsToProto(result.Organizations),
	}), nil
}

// RefreshToken rotates a valid refresh token and issues a new token pair.
func (h *AuthHandler) RefreshToken(
	ctx context.Context,
	req *connect.Request[authv1.RefreshTokenRequest],
) (*connect.Response[authv1.RefreshTokenResponse], error) {
	tokens, err := h.svc.RefreshToken(ctx, service.RefreshTokenRequest{
		RefreshToken: req.Msg.GetRefreshToken(),
	})
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(&authv1.RefreshTokenResponse{
		Tokens: authTokensToProto(tokens),
	}), nil
}

// Logout revokes the authenticated session and/or supplied refresh token.
func (h *AuthHandler) Logout(
	ctx context.Context,
	req *connect.Request[authv1.LogoutRequest],
) (*connect.Response[authv1.LogoutResponse], error) {
	principal, _ := middleware.PrincipalFromContext(ctx)

	if err := h.svc.Logout(ctx, service.LogoutRequest{
		SessionID:    principal.SessionID,
		RefreshToken: req.Msg.GetRefreshToken(),
		UserID:       principal.UserID,
	}); err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(&authv1.LogoutResponse{}), nil
}

// OAuthCallback completes an OAuth authorization code exchange.
func (h *AuthHandler) OAuthCallback(
	ctx context.Context,
	req *connect.Request[authv1.OAuthCallbackRequest],
) (*connect.Response[authv1.OAuthCallbackResponse], error) {
	result, err := h.svc.OAuthCallback(ctx, service.OAuthCallbackRequest{
		Provider:    req.Msg.GetProvider(),
		Code:        req.Msg.GetCode(),
		State:       req.Msg.GetState(),
		RedirectURI: req.Msg.GetRedirectUri(),
		UserAgent:   req.Header().Get("User-Agent"),
		IPAddress:   clientIPFromPeer(req.Peer().Addr),
	})
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(&authv1.OAuthCallbackResponse{
		User:          userToProto(result.User),
		Tokens:        authTokensToProto(result.Tokens),
		Organizations: orgMembershipsToProto(result.Organizations),
		CreatedUser:   result.CreatedUser,
	}), nil
}

// VerifyEmail consumes a verification token and marks the user's email verified.
func (h *AuthHandler) VerifyEmail(
	ctx context.Context,
	req *connect.Request[authv1.VerifyEmailRequest],
) (*connect.Response[authv1.VerifyEmailResponse], error) {
	user, err := h.svc.VerifyEmail(ctx, req.Msg.GetToken())
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(&authv1.VerifyEmailResponse{
		User: userToProto(user),
	}), nil
}

// CreateOrg creates a new organization owned by the authenticated user.
func (h *AuthHandler) CreateOrg(
	ctx context.Context,
	req *connect.Request[authv1.CreateOrgRequest],
) (*connect.Response[authv1.CreateOrgResponse], error) {
	userID, err := requirePrincipalUserID(ctx)
	if err != nil {
		return nil, err
	}

	result, err := h.svc.CreateOrg(ctx, service.CreateOrgRequest{
		UserID: userID,
		Name:   req.Msg.GetName(),
		Slug:   req.Msg.GetSlug(),
	})
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(&authv1.CreateOrgResponse{
		Organization: organizationToProto(result.Organization),
		Membership:   membershipToProto(result.Membership),
	}), nil
}

// ListOrgs returns organizations belonging to the authenticated user.
func (h *AuthHandler) ListOrgs(
	ctx context.Context,
	_ *connect.Request[authv1.ListOrgsRequest],
) (*connect.Response[authv1.ListOrgsResponse], error) {
	userID, err := requirePrincipalUserID(ctx)
	if err != nil {
		return nil, err
	}

	orgs, err := h.svc.ListOrgs(ctx, userID)
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(&authv1.ListOrgsResponse{
		Organizations: orgMembershipsToProto(orgs),
	}), nil
}

// InviteMember creates a member invitation for the active organization.
func (h *AuthHandler) InviteMember(
	ctx context.Context,
	req *connect.Request[authv1.InviteMemberRequest],
) (*connect.Response[authv1.InviteMemberResponse], error) {
	orgID, err := requireOrgID(ctx, req.Msg.OrgId)
	if err != nil {
		return nil, err
	}

	result, err := h.svc.InviteMember(ctx, service.InviteMemberRequest{
		OrgID: orgID,
		Email: req.Msg.GetEmail(),
		Role:  req.Msg.GetRole(),
	})
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(&authv1.InviteMemberResponse{
		Invitation: invitationToProto(result.Invitation),
	}), nil
}

// AcceptInvitation accepts a pending invitation for the authenticated user.
func (h *AuthHandler) AcceptInvitation(
	ctx context.Context,
	req *connect.Request[authv1.AcceptInvitationRequest],
) (*connect.Response[authv1.AcceptInvitationResponse], error) {
	userID, err := requirePrincipalUserID(ctx)
	if err != nil {
		return nil, err
	}

	result, err := h.svc.AcceptInvitation(ctx, service.AcceptInvitationRequest{
		UserID: userID,
		Token:  req.Msg.GetToken(),
	})
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(&authv1.AcceptInvitationResponse{
		Organization: organizationToProto(result.Organization),
		Membership:   membershipToProto(result.Membership),
	}), nil
}

// UpdateMemberRole updates a member's RBAC role within the active organization.
func (h *AuthHandler) UpdateMemberRole(
	ctx context.Context,
	req *connect.Request[authv1.UpdateMemberRoleRequest],
) (*connect.Response[authv1.UpdateMemberRoleResponse], error) {
	orgID, err := requireOrgID(ctx, req.Msg.OrgId)
	if err != nil {
		return nil, err
	}

	membership, err := h.svc.UpdateMemberRole(ctx, service.UpdateMemberRoleRequest{
		OrgID:  orgID,
		UserID: req.Msg.GetUserId(),
		Role:   req.Msg.GetRole(),
	})
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(&authv1.UpdateMemberRoleResponse{
		Membership: membershipToProto(membership),
	}), nil
}

// RemoveMember removes a member from the active organization.
func (h *AuthHandler) RemoveMember(
	ctx context.Context,
	req *connect.Request[authv1.RemoveMemberRequest],
) (*connect.Response[authv1.RemoveMemberResponse], error) {
	orgID, err := requireOrgID(ctx, req.Msg.OrgId)
	if err != nil {
		return nil, err
	}

	if err := h.svc.RemoveMember(ctx, service.RemoveMemberRequest{
		OrgID:  orgID,
		UserID: req.Msg.GetUserId(),
	}); err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(&authv1.RemoveMemberResponse{}), nil
}

// CreateAPIKey issues a scoped au_live_... API key for the active organization.
func (h *AuthHandler) CreateAPIKey(
	ctx context.Context,
	req *connect.Request[authv1.CreateAPIKeyRequest],
) (*connect.Response[authv1.CreateAPIKeyResponse], error) {
	userID, err := requirePrincipalUserID(ctx)
	if err != nil {
		return nil, err
	}

	orgID, err := requireOrgID(ctx, req.Msg.OrgId)
	if err != nil {
		return nil, err
	}

	var expiresAt *time.Time
	if req.Msg.ExpiresAt != nil {
		if tsErr := req.Msg.ExpiresAt.CheckValid(); tsErr != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("invalid expires_at timestamp"))
		}

		expiresAt = new(req.Msg.ExpiresAt.AsTime().UTC())
	}

	result, err := h.svc.CreateAPIKey(ctx, service.CreateAPIKeyRequest{
		OrgID:     orgID,
		CreatedBy: userID,
		Name:      req.Msg.GetName(),
		Scopes:    req.Msg.GetScopes(),
		ExpiresAt: expiresAt,
	})
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(&authv1.CreateAPIKeyResponse{
		ApiKey:       apiKeyToProto(result.APIKey),
		PlaintextKey: result.PlaintextKey,
	}), nil
}

// ListAPIKeys returns non-secret API key metadata for the active organization.
func (h *AuthHandler) ListAPIKeys(
	ctx context.Context,
	req *connect.Request[authv1.ListAPIKeysRequest],
) (*connect.Response[authv1.ListAPIKeysResponse], error) {
	orgID, err := requireOrgID(ctx, req.Msg.OrgId)
	if err != nil {
		return nil, err
	}

	keys, err := h.svc.ListAPIKeys(ctx, orgID)
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	pbKeys := make([]*authv1.APIKey, 0, len(keys))
	for _, key := range keys {
		pbKeys = append(pbKeys, apiKeyToProto(key))
	}

	return connect.NewResponse(&authv1.ListAPIKeysResponse{
		ApiKeys: pbKeys,
	}), nil
}

// RevokeAPIKey marks an organization's API key as revoked.
func (h *AuthHandler) RevokeAPIKey(
	ctx context.Context,
	req *connect.Request[authv1.RevokeAPIKeyRequest],
) (*connect.Response[authv1.RevokeAPIKeyResponse], error) {
	orgID, err := requireOrgID(ctx, req.Msg.OrgId)
	if err != nil {
		return nil, err
	}

	key, err := h.svc.RevokeAPIKey(ctx, service.RevokeAPIKeyRequest{
		OrgID:    orgID,
		APIKeyID: req.Msg.GetApiKeyId(),
	})
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(&authv1.RevokeAPIKeyResponse{
		ApiKey: apiKeyToProto(key),
	}), nil
}

// StartDeviceAuth initiates a CLI device authorization flow.
func (h *AuthHandler) StartDeviceAuth(
	ctx context.Context,
	req *connect.Request[authv1.StartDeviceAuthRequest],
) (*connect.Response[authv1.StartDeviceAuthResponse], error) {
	res, err := h.svc.StartDeviceAuth(ctx, req.Msg.GetClientName())
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(&authv1.StartDeviceAuthResponse{
		DeviceCode:              res.DeviceCode,
		UserCode:                res.UserCode,
		VerificationUri:         res.VerificationURI,
		VerificationUriComplete: res.VerificationURIComplete,
		ExpiresInSeconds:        res.ExpiresInSeconds,
		IntervalSeconds:         res.IntervalSeconds,
	}), nil
}

// ApproveDeviceAuth approves or denies a pending CLI device login from an
// authenticated interactive user session.
func (h *AuthHandler) ApproveDeviceAuth(
	ctx context.Context,
	req *connect.Request[authv1.ApproveDeviceAuthRequest],
) (*connect.Response[authv1.ApproveDeviceAuthResponse], error) {
	userID, err := requirePrincipalUserID(ctx)
	if err != nil {
		return nil, err
	}

	orgID, err := requireOrgID(ctx, req.Msg.OrgId)
	if err != nil {
		return nil, err
	}

	res, err := h.svc.ApproveDeviceAuth(ctx, service.ApproveDeviceAuthRequest{
		OrgID:      orgID,
		ApprovedBy: userID,
		UserCode:   req.Msg.GetUserCode(),
		Approve:    req.Msg.GetApprove(),
		KeyName:    req.Msg.GetKeyName(),
		Scopes:     req.Msg.GetScopes(),
	})
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	resp := &authv1.ApproveDeviceAuthResponse{
		Status: res.Status,
	}
	if res.APIKeyID != "" {
		resp.ApiKeyId = new(res.APIKeyID)
	}
	if res.KeyPrefix != "" {
		resp.KeyPrefix = new(res.KeyPrefix)
	}

	return connect.NewResponse(resp), nil
}

// PollDeviceAuth polls a device authorization request and returns the minted
// API key exactly once after approval.
func (h *AuthHandler) PollDeviceAuth(
	ctx context.Context,
	req *connect.Request[authv1.PollDeviceAuthRequest],
) (*connect.Response[authv1.PollDeviceAuthResponse], error) {
	res, err := h.svc.PollDeviceAuth(ctx, req.Msg.GetDeviceCode())
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	resp := &authv1.PollDeviceAuthResponse{
		Status: res.Status,
	}
	if res.APIKey != "" {
		resp.ApiKey = new(res.APIKey)
	}
	if res.OrgID != "" {
		resp.OrgId = new(res.OrgID)
	}
	if res.KeyPrefix != "" {
		resp.KeyPrefix = new(res.KeyPrefix)
	}

	return connect.NewResponse(resp), nil
}

// AuthenticateBearer validates a bearer JWT or API key for an internal caller.
// It is protected by InternalAuthInterceptor and excluded from gateway
// DefaultRPCPolicies.
func (h *AuthHandler) AuthenticateBearer(
	ctx context.Context,
	req *connect.Request[authv1.AuthenticateBearerRequest],
) (*connect.Response[authv1.AuthenticateBearerResponse], error) {
	principal, err := h.svc.AuthenticateBearer(ctx, req.Msg.GetToken(), req.Msg.GetRequestedOrgId())
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	var claims map[string]string
	if len(principal.Metadata) > 0 {
		claims = make(map[string]string, len(principal.Metadata))
		for k, v := range principal.Metadata {
			if s, ok := v.(string); ok {
				claims[k] = s
			}
		}
		if len(claims) == 0 {
			claims = nil
		}
	}

	return connect.NewResponse(&authv1.AuthenticateBearerResponse{
		UserId:     principal.UserID,
		OrgId:      principal.OrgID,
		SessionId:  principal.SessionID,
		Role:       principal.Role,
		Scopes:     principal.Scopes,
		AuthMethod: principal.AuthMethod,
		Claims:     claims,
	}), nil
}

// CountOrgMembers returns the active membership count for an organization for
// internal callers such as cmd/billing.
func (h *AuthHandler) CountOrgMembers(
	ctx context.Context,
	req *connect.Request[authv1.CountOrgMembersRequest],
) (*connect.Response[authv1.CountOrgMembersResponse], error) {
	orgID := strings.TrimSpace(req.Msg.GetOrgId())
	if orgID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("org_id is required"))
	}

	count, err := h.svc.CountOrgMembers(ctx, orgID)
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(&authv1.CountOrgMembersResponse{
		Count: count,
	}), nil
}

func requirePrincipalUserID(ctx context.Context) (string, error) {
	principal, ok := middleware.PrincipalFromContext(ctx)
	if !ok || strings.TrimSpace(principal.UserID) == "" {
		return "", connect.NewError(connect.CodeUnauthenticated, errors.New("authenticated user is required"))
	}

	return strings.TrimSpace(principal.UserID), nil
}

func requireOrgID(ctx context.Context, reqOrgID *string) (string, error) {
	orgID, err := resolveTenantID(ctx, reqOrgID, "")
	if err != nil {
		return "", err
	}
	if orgID == "" {
		return "", connect.NewError(connect.CodeInvalidArgument, errors.New("org_id is required"))
	}

	return orgID, nil
}

func clientIPFromPeer(addr string) string {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return ""
	}

	if host, _, err := net.SplitHostPort(trimmed); err == nil {
		return host
	}

	return trimmed
}

func userToProto(u service.User) *authv1.User {
	return &authv1.User{
		Id:              u.ID,
		Email:           u.Email,
		Name:            u.Name,
		EmailVerifiedAt: optionalTimestampPtr(u.EmailVerifiedAt),
		CreatedAt:       optionalTimestamp(u.CreatedAt),
	}
}

func organizationToProto(o service.Organization) *authv1.Organization {
	return &authv1.Organization{
		Id:        o.ID,
		Name:      o.Name,
		Slug:      o.Slug,
		CreatedAt: optionalTimestamp(o.CreatedAt),
	}
}

func membershipToProto(m service.Membership) *authv1.Membership {
	var email, name *string
	if m.Email != "" {
		email = new(m.Email)
	}
	if m.Name != "" {
		name = new(m.Name)
	}

	return &authv1.Membership{
		OrgId:     m.OrgID,
		UserId:    m.UserID,
		Role:      m.Role,
		CreatedAt: optionalTimestamp(m.CreatedAt),
		Email:     email,
		Name:      name,
	}
}

func orgMembershipsToProto(items []service.OrganizationMembership) []*authv1.OrganizationMembership {
	out := make([]*authv1.OrganizationMembership, 0, len(items))
	for _, item := range items {
		out = append(out, &authv1.OrganizationMembership{
			Organization: organizationToProto(item.Organization),
			Role:         item.Role,
			JoinedAt:     optionalTimestamp(item.JoinedAt),
		})
	}

	return out
}

func invitationToProto(inv service.Invitation) *authv1.Invitation {
	return &authv1.Invitation{
		Id:         inv.ID,
		OrgId:      inv.OrgID,
		Email:      inv.Email,
		Role:       inv.Role,
		ExpiresAt:  optionalTimestamp(inv.ExpiresAt),
		AcceptedAt: optionalTimestampPtr(inv.AcceptedAt),
		CreatedAt:  optionalTimestamp(inv.CreatedAt),
	}
}

func apiKeyToProto(k service.APIKey) *authv1.APIKey {
	return &authv1.APIKey{
		Id:         k.ID,
		OrgId:      k.OrgID,
		CreatedBy:  k.CreatedBy,
		Name:       k.Name,
		KeyPrefix:  k.KeyPrefix,
		Scopes:     k.Scopes,
		LastUsedAt: optionalTimestampPtr(k.LastUsedAt),
		ExpiresAt:  optionalTimestampPtr(k.ExpiresAt),
		RevokedAt:  optionalTimestampPtr(k.RevokedAt),
		CreatedAt:  optionalTimestamp(k.CreatedAt),
	}
}

func authTokensToProto(t service.AuthTokens) *authv1.AuthTokens {
	return &authv1.AuthTokens{
		AccessToken:      t.AccessToken,
		RefreshToken:     t.RefreshToken,
		AccessExpiresAt:  optionalTimestamp(t.AccessExpiresAt),
		RefreshExpiresAt: optionalTimestamp(t.RefreshExpiresAt),
	}
}

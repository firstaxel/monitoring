package middleware

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"

	"connectrpc.com/connect"

	"github.com/firstaxel/monitoring/pkg/apperr"
)

// AuthMode selects whether Connect-Go RPCs require authentication and RBAC.
type AuthMode string

// Supported authentication modes.
const (
	AuthModeEnforced AuthMode = "enforced"
	AuthModeDisabled AuthMode = "disabled"
)

// AuthMethod constants populated on Principal.AuthMethod.
const (
	AuthMethodJWT      = "jwt"
	AuthMethodAPIKey   = "api_key"
	AuthMethodDisabled = "disabled"
)

// Organization RBAC role constants.
const (
	RoleOwner     = "OWNER"
	RoleAdmin     = "ADMIN"
	RoleDeveloper = "DEVELOPER"
	RoleAuditor   = "AUDITOR"
)

// HTTP headers inspected by AuthInterceptor.
const (
	HeaderAuthorization = "Authorization"
	HeaderOrgID         = "X-Org-ID"
)

// API key scope constants checked by default RPC authorization rules.
const (
	ScopeProxyWrite        = "proxy:write"
	ScopeRunsRead          = "runs:read"
	ScopeRunsRollback      = "runs:rollback"
	ScopePolicyRead        = "policy:read"
	ScopePolicyWrite       = "policy:write"
	ScopeAPIKeysRead       = "api_keys:read"
	ScopeNotificationsRead = "notifications:read"
	ScopeBillingRead       = "billing:read"
)

// AccessLevel classifies whether a Connect-Go procedure is public,
// user-scoped, or organization-scoped.
type AccessLevel int

const (
	// AccessAuthenticated requires a valid user identity without requiring an
	// active organization. API keys are rejected unless AllowAPIKey is true.
	AccessAuthenticated AccessLevel = iota
	// AccessPublic allows unauthenticated requests.
	AccessPublic
	// AccessOrg requires an active organization ID plus role authorization
	// (for JWT/session callers) or scope authorization (for API key callers).
	AccessOrg
)

// Principal identifies the authenticated caller injected into request context.
type Principal struct {
	UserID     string
	OrgID      string
	SessionID  string
	Role       string
	Scopes     []string
	AuthMethod string
	Claims     map[string]string
}

// HasScope reports whether p holds scope.
func (p Principal) HasScope(scope string) bool {
	return slices.Contains(p.Scopes, scope)
}

func clonePrincipal(p Principal) Principal {
	p.Scopes = slices.Clone(p.Scopes)
	if p.Claims != nil {
		p.Claims = maps.Clone(p.Claims)
	}

	return p
}

// Authenticator validates a bearer token (JWT or au_... API key) and resolves
// the caller Principal for the optional requestedOrgID.
type Authenticator interface {
	AuthenticateBearer(ctx context.Context, token, requestedOrgID string) (Principal, error)
}

// Authorizer allows callers to replace or extend default RBAC and scope checks
// for authenticated Connect-Go procedures.
type Authorizer interface {
	Authorize(ctx context.Context, procedure string, principal Principal) error
}

// RPCPolicy describes the authentication and authorization requirement for a
// Connect-Go procedure or service prefix.
type RPCPolicy struct {
	Access         AccessLevel
	AllowedRoles   []string
	RequiredScopes []string
	AllowAPIKey    bool
}

// AuthOption customizes AuthInterceptor behavior and RBAC policies.
type AuthOption func(*authInterceptor)

// WithProcedurePolicy sets or overrides the RPCPolicy for an exact procedure
// path (for example "/journal.v1.RunService/ListRuns").
func WithProcedurePolicy(procedure string, policy RPCPolicy) AuthOption {
	return func(a *authInterceptor) {
		key := strings.TrimSpace(procedure)
		if key == "" {
			return
		}

		a.policies[key] = cloneRPCPolicy(policy)
	}
}

// WithProcedurePolicies merges multiple exact procedure policies into the
// interceptor's policy table.
func WithProcedurePolicies(policies map[string]RPCPolicy) AuthOption {
	return func(a *authInterceptor) {
		for proc, policy := range policies {
			key := strings.TrimSpace(proc)
			if key == "" {
				continue
			}

			a.policies[key] = cloneRPCPolicy(policy)
		}
	}
}

// WithServicePrefixPolicy sets or overrides the default RPCPolicy for all
// procedures sharing prefix (for example "/ingest.v1.IngestService/").
func WithServicePrefixPolicy(prefix string, policy RPCPolicy) AuthOption {
	return func(a *authInterceptor) {
		key := strings.TrimSpace(prefix)
		if key == "" {
			return
		}

		a.prefixPolicies[key] = cloneRPCPolicy(policy)
	}
}

// WithAuthorizer installs a custom Authorizer invoked after authentication
// (and after AccessPublic checks) instead of the built-in RBAC/scope rules.
func WithAuthorizer(authorizer Authorizer) AuthOption {
	return func(a *authInterceptor) {
		a.authorizer = authorizer
	}
}

type principalContextKey struct{}

// WithPrincipal returns a child context carrying a defensive copy of p.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalContextKey{}, clonePrincipal(p))
}

// PrincipalFromContext returns the Principal attached to ctx by
// AuthInterceptor or WithPrincipal.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	if ctx == nil {
		return Principal{}, false
	}

	p, ok := ctx.Value(principalContextKey{}).(Principal)
	if !ok {
		return Principal{}, false
	}

	return clonePrincipal(p), true
}

// ParseAuthMode parses raw into AuthModeEnforced or AuthModeDisabled. Empty
// values default to AuthModeEnforced (fail-closed).
func ParseAuthMode(raw string) (AuthMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", string(AuthModeEnforced):
		return AuthModeEnforced, nil
	case string(AuthModeDisabled):
		return AuthModeDisabled, nil
	default:
		return "", fmt.Errorf("middleware: invalid auth mode %q (expected %q or %q)", raw, AuthModeEnforced, AuthModeDisabled)
	}
}

type authInterceptor struct {
	auth            Authenticator
	mode            AuthMode
	defaultTenantID string
	policies        map[string]RPCPolicy
	prefixPolicies  map[string]RPCPolicy
	authorizer      Authorizer
}

// AuthInterceptor returns a Connect-Go interceptor enforcing bearer
// authentication and per-RPC RBAC/scope authorization for both unary and
// streaming handler RPCs. When mode is AuthModeDisabled, a synthetic OWNER
// principal scoped to defaultTenantID with AuthMethodDisabled is injected so
// downstream handlers operate uniformly.
func AuthInterceptor(auth Authenticator, mode AuthMode, defaultTenantID string, opts ...AuthOption) connect.Interceptor {
	if mode != AuthModeDisabled {
		mode = AuthModeEnforced
	}

	a := &authInterceptor{
		auth:            auth,
		mode:            mode,
		defaultTenantID: strings.TrimSpace(defaultTenantID),
		policies:        DefaultRPCPolicies(),
		prefixPolicies:  defaultPrefixPolicies(),
	}

	for _, opt := range opts {
		if opt != nil {
			opt(a)
		}
	}

	return a
}

func (a *authInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		authedCtx, err := a.authenticateAndAuthorize(ctx, req.Spec().Procedure, req.Header())
		if err != nil {
			return nil, err
		}

		return next(authedCtx, req)
	}
}

func (*authInterceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

func (a *authInterceptor) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return func(ctx context.Context, conn connect.StreamingHandlerConn) error {
		authedCtx, err := a.authenticateAndAuthorize(ctx, conn.Spec().Procedure, conn.RequestHeader())
		if err != nil {
			return err
		}

		return next(authedCtx, conn)
	}
}

func (a *authInterceptor) authenticateAndAuthorize(
	ctx context.Context,
	procedure string,
	header http.Header,
) (context.Context, error) {
	if a.mode == AuthModeDisabled {
		return WithPrincipal(ctx, Principal{
			OrgID:      a.defaultTenantID,
			Role:       RoleOwner,
			AuthMethod: AuthMethodDisabled,
		}), nil
	}

	policy, policyFound := a.lookupPolicy(procedure)
	if policyFound && policy.Access == AccessPublic {
		return ctx, nil
	}

	token, ok := extractBearerToken(header)
	if !ok {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("missing or malformed bearer token"))
	}

	if a.auth == nil {
		slog.ErrorContext(ctx, "auth interceptor misconfigured: authenticator is nil",
			slog.String("procedure", procedure),
		)

		return nil, connect.NewError(connect.CodeInternal, errors.New("authentication is unavailable"))
	}

	requestedOrgID := strings.TrimSpace(header.Get(HeaderOrgID))
	if a.authorizer == nil && policyFound && policy.Access == AccessAuthenticated {
		// User-scoped RPCs ignore X-Org-ID so a stale org selection does not
		// block Logout, ListOrgs, CreateOrg, or AcceptInvitation.
		requestedOrgID = ""
	}

	principal, err := a.auth.AuthenticateBearer(ctx, token, requestedOrgID)
	if err != nil {
		return nil, toAuthConnectError(ctx, procedure, err)
	}

	if a.authorizer != nil {
		if authzErr := a.authorizer.Authorize(ctx, procedure, clonePrincipal(principal)); authzErr != nil {
			return nil, toAuthzConnectError(ctx, procedure, authzErr)
		}

		return WithPrincipal(ctx, principal), nil
	}

	if authzErr := authorizeDefault(procedure, principal, requestedOrgID, policy, policyFound); authzErr != nil {
		return nil, authzErr
	}

	return WithPrincipal(ctx, principal), nil
}

func (a *authInterceptor) lookupPolicy(procedure string) (RPCPolicy, bool) {
	if policy, ok := a.policies[procedure]; ok {
		return policy, true
	}

	var (
		bestPrefix string
		bestPolicy RPCPolicy
		found      bool
	)
	for prefix, policy := range a.prefixPolicies {
		if strings.HasPrefix(procedure, prefix) && len(prefix) > len(bestPrefix) {
			bestPrefix = prefix
			bestPolicy = policy
			found = true
		}
	}

	return bestPolicy, found
}

func authorizeDefault(
	procedure string,
	principal Principal,
	requestedOrgID string,
	policy RPCPolicy,
	policyFound bool,
) error {
	if !policyFound {
		return connect.NewError(connect.CodePermissionDenied, fmt.Errorf("procedure %q is not authorized", procedure))
	}

	switch policy.Access {
	case AccessPublic:
		return nil

	case AccessAuthenticated:
		if strings.TrimSpace(principal.UserID) == "" {
			return connect.NewError(connect.CodeUnauthenticated, errors.New("authenticated user is required"))
		}
		if principal.AuthMethod == AuthMethodAPIKey && !policy.AllowAPIKey {
			return connect.NewError(connect.CodePermissionDenied, errors.New("api key is not permitted for this procedure"))
		}

		return nil

	case AccessOrg:
		if strings.TrimSpace(principal.OrgID) == "" {
			if requestedOrgID == "" {
				return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("%s header is required", HeaderOrgID))
			}

			return connect.NewError(connect.CodePermissionDenied, errors.New("caller is not authorized for the requested organization"))
		}

		if principal.AuthMethod == AuthMethodAPIKey {
			if len(policy.RequiredScopes) == 0 {
				return connect.NewError(connect.CodePermissionDenied, errors.New("api key is not permitted for this procedure"))
			}

			for _, scope := range policy.RequiredScopes {
				if !principal.HasScope(scope) {
					return connect.NewError(connect.CodePermissionDenied, fmt.Errorf("missing required api key scope %q", scope))
				}
			}

			return nil
		}

		role := strings.ToUpper(strings.TrimSpace(principal.Role))
		if slices.Contains(policy.AllowedRoles, role) {
			return nil
		}

		return connect.NewError(connect.CodePermissionDenied, fmt.Errorf("role %q is not authorized for this procedure", principal.Role))

	default:
		return connect.NewError(connect.CodePermissionDenied, errors.New("procedure access policy denied"))
	}
}

func extractBearerToken(header http.Header) (string, bool) {
	if header == nil {
		return "", false
	}

	raw := strings.TrimSpace(header.Get(HeaderAuthorization))
	if raw == "" {
		return "", false
	}

	scheme, rest, ok := strings.Cut(raw, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}

	token := strings.TrimSpace(rest)
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return "", false
	}

	return token, true
}

func toAuthConnectError(ctx context.Context, procedure string, err error) error {
	if _, ok := errors.AsType[*connect.Error](err); ok {
		return err
	}

	if appErr, ok := errors.AsType[*apperr.Error](err); ok {
		code := connectCodeFromStatus(appErr.Status)
		if appErr.Status >= http.StatusInternalServerError {
			slog.ErrorContext(ctx, "bearer authentication failed",
				slog.String("procedure", procedure),
				slog.Any("error", err),
			)

			return connect.NewError(connect.CodeInternal, errors.New("authentication error"))
		}

		msg := strings.TrimSpace(appErr.Message)
		if msg == "" {
			msg = http.StatusText(appErr.Status)
		}

		return connect.NewError(code, errors.New(msg))
	}

	switch {
	case errors.Is(err, apperr.ErrUnauthorized):
		return connect.NewError(connect.CodeUnauthenticated, errors.New(apperr.ErrUnauthorized.Error()))
	case errors.Is(err, apperr.ErrValidation):
		return connect.NewError(connect.CodeInvalidArgument, errors.New(apperr.ErrValidation.Error()))
	case errors.Is(err, context.Canceled):
		return connect.NewError(connect.CodeCanceled, errors.New("request canceled"))
	case errors.Is(err, context.DeadlineExceeded):
		return connect.NewError(connect.CodeDeadlineExceeded, errors.New("deadline exceeded"))
	default:
		slog.ErrorContext(ctx, "bearer authentication failed",
			slog.String("procedure", procedure),
			slog.Any("error", err),
		)

		return connect.NewError(connect.CodeInternal, errors.New("authentication error"))
	}
}

func toAuthzConnectError(ctx context.Context, procedure string, err error) error {
	if _, ok := errors.AsType[*connect.Error](err); ok {
		return err
	}

	if appErr, ok := errors.AsType[*apperr.Error](err); ok {
		if appErr.Status >= http.StatusInternalServerError {
			slog.ErrorContext(ctx, "authorization check failed",
				slog.String("procedure", procedure),
				slog.Any("error", err),
			)

			return connect.NewError(connect.CodeInternal, errors.New("authorization error"))
		}

		msg := strings.TrimSpace(appErr.Message)
		if msg == "" {
			msg = http.StatusText(appErr.Status)
		}

		return connect.NewError(connectCodeFromStatus(appErr.Status), errors.New(msg))
	}

	return connect.NewError(connect.CodePermissionDenied, errors.New(err.Error()))
}

func connectCodeFromStatus(status int) connect.Code {
	switch status {
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		return connect.CodeInvalidArgument
	case http.StatusUnauthorized:
		return connect.CodeUnauthenticated
	case http.StatusForbidden:
		return connect.CodePermissionDenied
	case http.StatusNotFound:
		return connect.CodeNotFound
	case http.StatusConflict:
		return connect.CodeAborted
	case http.StatusTooManyRequests:
		return connect.CodeResourceExhausted
	case http.StatusServiceUnavailable:
		return connect.CodeUnavailable
	case http.StatusRequestTimeout, http.StatusGatewayTimeout:
		return connect.CodeDeadlineExceeded
	default:
		return connect.CodeInternal
	}
}

// DefaultRPCPolicies returns a fresh copy of the default per-procedure RBAC and
// API key scope table covering AuthService, PolicyService, RunService,
// IngestService, NotificationService, and BillingService.
func DefaultRPCPolicies() map[string]RPCPolicy {
	auditorRoles := []string{RoleAuditor, RoleDeveloper, RoleAdmin, RoleOwner}
	developerRoles := []string{RoleDeveloper, RoleAdmin, RoleOwner}
	adminRoles := []string{RoleAdmin, RoleOwner}

	public := RPCPolicy{Access: AccessPublic}
	authenticated := RPCPolicy{Access: AccessAuthenticated}

	return map[string]RPCPolicy{
		// Public auth RPCs.
		"/auth.v1.AuthService/Register":        public,
		"/auth.v1.AuthService/Login":           public,
		"/auth.v1.AuthService/RefreshToken":    public,
		"/auth.v1.AuthService/OAuthCallback":   public,
		"/auth.v1.AuthService/VerifyEmail":     public,
		"/auth.v1.AuthService/StartDeviceAuth": public,
		"/auth.v1.AuthService/PollDeviceAuth":  public,

		// User-scoped authenticated auth RPCs (no org required).
		"/auth.v1.AuthService/Logout":           authenticated,
		"/auth.v1.AuthService/CreateOrg":        authenticated,
		"/auth.v1.AuthService/ListOrgs":         authenticated,
		"/auth.v1.AuthService/AcceptInvitation": authenticated,

		// Org-scoped auth RPCs.
		"/auth.v1.AuthService/ListAPIKeys":       {Access: AccessOrg, AllowedRoles: auditorRoles, RequiredScopes: []string{ScopeAPIKeysRead}},
		"/auth.v1.AuthService/CreateAPIKey":      {Access: AccessOrg, AllowedRoles: developerRoles},
		"/auth.v1.AuthService/RevokeAPIKey":      {Access: AccessOrg, AllowedRoles: adminRoles},
		"/auth.v1.AuthService/ApproveDeviceAuth": {Access: AccessOrg, AllowedRoles: developerRoles, AllowAPIKey: false},
		"/auth.v1.AuthService/InviteMember":      {Access: AccessOrg, AllowedRoles: adminRoles},
		"/auth.v1.AuthService/UpdateMemberRole":  {Access: AccessOrg, AllowedRoles: adminRoles},
		"/auth.v1.AuthService/RemoveMember":      {Access: AccessOrg, AllowedRoles: adminRoles},

		// PolicyService RPCs.
		"/policy.v1.PolicyService/GetPolicy":          {Access: AccessOrg, AllowedRoles: auditorRoles, RequiredScopes: []string{ScopePolicyRead}},
		"/policy.v1.PolicyService/ListPolicyVersions": {Access: AccessOrg, AllowedRoles: auditorRoles, RequiredScopes: []string{ScopePolicyRead}},
		"/policy.v1.PolicyService/TestPolicy":         {Access: AccessOrg, AllowedRoles: auditorRoles, RequiredScopes: []string{ScopePolicyRead}},
		"/policy.v1.PolicyService/UpdatePolicy":       {Access: AccessOrg, AllowedRoles: adminRoles, RequiredScopes: []string{ScopePolicyWrite}},

		// RunService RPCs.
		"/journal.v1.RunService/ListRuns":          {Access: AccessOrg, AllowedRoles: auditorRoles, RequiredScopes: []string{ScopeRunsRead}},
		"/journal.v1.RunService/GetRun":            {Access: AccessOrg, AllowedRoles: auditorRoles, RequiredScopes: []string{ScopeRunsRead}},
		"/journal.v1.RunService/ListActions":       {Access: AccessOrg, AllowedRoles: auditorRoles, RequiredScopes: []string{ScopeRunsRead}},
		"/journal.v1.RunService/WatchRun":          {Access: AccessOrg, AllowedRoles: auditorRoles, RequiredScopes: []string{ScopeRunsRead}},
		"/journal.v1.RunService/GetDashboardStats": {Access: AccessOrg, AllowedRoles: auditorRoles, RequiredScopes: []string{ScopeRunsRead}},
		"/journal.v1.RunService/ListAdapters":      {Access: AccessOrg, AllowedRoles: auditorRoles, RequiredScopes: []string{ScopeRunsRead}},
		"/journal.v1.RunService/RollbackRun":       {Access: AccessOrg, AllowedRoles: developerRoles, RequiredScopes: []string{ScopeRunsRollback}},
		"/journal.v1.RunService/RollbackToSeq":     {Access: AccessOrg, AllowedRoles: developerRoles, RequiredScopes: []string{ScopeRunsRollback}},

		// IngestService RPCs.
		"/ingest.v1.IngestService/GetEffectivePolicy": {Access: AccessOrg, AllowedRoles: developerRoles, RequiredScopes: []string{ScopeProxyWrite}},
		"/ingest.v1.IngestService/StartRun":           {Access: AccessOrg, AllowedRoles: developerRoles, RequiredScopes: []string{ScopeProxyWrite}},
		"/ingest.v1.IngestService/RecordAction":       {Access: AccessOrg, AllowedRoles: developerRoles, RequiredScopes: []string{ScopeProxyWrite}},
		"/ingest.v1.IngestService/CompleteRun":        {Access: AccessOrg, AllowedRoles: developerRoles, RequiredScopes: []string{ScopeProxyWrite}},
		"/ingest.v1.IngestService/BeginRollback":      {Access: AccessOrg, AllowedRoles: developerRoles, RequiredScopes: []string{ScopeRunsRollback}},
		"/ingest.v1.IngestService/ReportRollbackStep": {Access: AccessOrg, AllowedRoles: developerRoles, RequiredScopes: []string{ScopeRunsRollback}},
		"/ingest.v1.IngestService/FinishRollback":     {Access: AccessOrg, AllowedRoles: developerRoles, RequiredScopes: []string{ScopeRunsRollback}},

		// NotificationService RPCs (mounted in later wave).
		"/notification.v1.NotificationService/ListChannels":         {Access: AccessOrg, AllowedRoles: auditorRoles, RequiredScopes: []string{ScopeNotificationsRead}},
		"/notification.v1.NotificationService/ListAlertRules":       {Access: AccessOrg, AllowedRoles: auditorRoles, RequiredScopes: []string{ScopeNotificationsRead}},
		"/notification.v1.NotificationService/ListDeliveries":       {Access: AccessOrg, AllowedRoles: auditorRoles, RequiredScopes: []string{ScopeNotificationsRead}},
		"/notification.v1.NotificationService/CreateChannel":        {Access: AccessOrg, AllowedRoles: adminRoles},
		"/notification.v1.NotificationService/DeleteChannel":        {Access: AccessOrg, AllowedRoles: adminRoles},
		"/notification.v1.NotificationService/CreateAlertRule":      {Access: AccessOrg, AllowedRoles: adminRoles},
		"/notification.v1.NotificationService/DeleteAlertRule":      {Access: AccessOrg, AllowedRoles: adminRoles},
		"/notification.v1.NotificationService/SendTestNotification": {Access: AccessOrg, AllowedRoles: adminRoles},

		// BillingService RPCs (mounted in later wave).
		"/billing.v1.BillingService/GetSubscription":            {Access: AccessOrg, AllowedRoles: auditorRoles, RequiredScopes: []string{ScopeBillingRead}},
		"/billing.v1.BillingService/ListPlans":                  {Access: AccessOrg, AllowedRoles: auditorRoles, RequiredScopes: []string{ScopeBillingRead}},
		"/billing.v1.BillingService/GetUsage":                   {Access: AccessOrg, AllowedRoles: auditorRoles, RequiredScopes: []string{ScopeBillingRead}},
		"/billing.v1.BillingService/CreateCheckoutSession":      {Access: AccessOrg, AllowedRoles: adminRoles},
		"/billing.v1.BillingService/CreateBillingPortalSession": {Access: AccessOrg, AllowedRoles: adminRoles},
	}
}

func defaultPrefixPolicies() map[string]RPCPolicy {
	return map[string]RPCPolicy{
		"/ingest.v1.IngestService/": {
			Access:         AccessOrg,
			AllowedRoles:   []string{RoleDeveloper, RoleAdmin, RoleOwner},
			RequiredScopes: []string{ScopeProxyWrite},
		},
	}
}

func cloneRPCPolicy(p RPCPolicy) RPCPolicy {
	p.AllowedRoles = slices.Clone(p.AllowedRoles)
	p.RequiredScopes = slices.Clone(p.RequiredScopes)

	return p
}

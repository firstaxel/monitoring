package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"

	authv1 "github.com/firstaxel/monitoring/gen/auth/v1"
	"github.com/firstaxel/monitoring/gen/auth/v1/authv1connect"
	"github.com/firstaxel/monitoring/pkg/middleware"
	"github.com/firstaxel/monitoring/pkg/ratelimit"
)

const (
	gatewayServiceName = "gateway"
	apiKeyPrefixAny    = "au_"
	jwtCacheKeyPrefix  = "jwt:"
)

type apiKeyHashContextKey struct{}

// WithAPIKeyHash stores the SHA-256 hex hash of a verified API key in ctx.
// Never pass a plaintext API key to this helper.
func WithAPIKeyHash(ctx context.Context, keyHash string) context.Context {
	return context.WithValue(ctx, apiKeyHashContextKey{}, strings.TrimSpace(keyHash))
}

// APIKeyHashFromContext returns the SHA-256 hex hash of the verified API key
// from ctx, or empty string when absent.
func APIKeyHashFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	h, _ := ctx.Value(apiKeyHashContextKey{}).(string)
	return h
}

// AuthConfig configures gateway bearer authentication, caching, policy
// enforcement, and internal HMAC signing.
type AuthConfig struct {
	Mode               middleware.AuthMode
	DefaultTenantID    string
	InternalAuthSecret string
	AuthClient         authv1connect.AuthServiceClient
	Cache              ratelimit.Cache
	Limiter            ratelimit.Limiter
	AuthMissRateLimit  RateLimitRule
	APIKeyCacheTTL     time.Duration
	MembershipCacheTTL time.Duration
	Now                func() time.Time
}

// Authenticator enforces middleware.DefaultRPCPolicies() (deny-by-default for
// unlisted and internal-only RPCs), validates bearer credentials via cached
// AuthService.AuthenticateBearer calls, enforces RBAC and API-key scopes, and
// signs outbound internal headers bound to the exact Connect-Go procedure path.
type Authenticator struct {
	mode               middleware.AuthMode
	defaultTenantID    string
	secret             string
	authClient         authv1connect.AuthServiceClient
	cache              ratelimit.Cache
	limiter            ratelimit.Limiter
	authMissRule       RateLimitRule
	apiKeyCacheTTL     time.Duration
	membershipCacheTTL time.Duration
	now                func() time.Time
	policies           map[string]middleware.RPCPolicy
}

// NewAuthenticator creates an Authenticator from cfg. In AuthModeEnforced, a
// non-empty InternalAuthSecret is required.
func NewAuthenticator(cfg AuthConfig) (*Authenticator, error) {
	mode := cfg.Mode
	if mode != middleware.AuthModeDisabled {
		mode = middleware.AuthModeEnforced
	}

	if mode == middleware.AuthModeEnforced && strings.TrimSpace(cfg.InternalAuthSecret) == "" {
		return nil, errors.New("gateway: internal auth secret is required when auth mode is enforced")
	}

	apiKeyTTL := cfg.APIKeyCacheTTL
	if apiKeyTTL <= 0 {
		apiKeyTTL = ratelimit.DefaultAPIKeyCacheTTL
	}
	membershipTTL := cfg.MembershipCacheTTL
	if membershipTTL <= 0 {
		membershipTTL = ratelimit.DefaultMembershipCacheTTL
	}
	authMissRule := cfg.AuthMissRateLimit
	if authMissRule.Limit <= 0 {
		authMissRule.Limit = DefaultAuthMissRateLimit
	}
	if authMissRule.Window <= 0 {
		authMissRule.Window = DefaultAuthMissRateWindow
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &Authenticator{
		mode:               mode,
		defaultTenantID:    strings.TrimSpace(cfg.DefaultTenantID),
		secret:             cfg.InternalAuthSecret,
		authClient:         cfg.AuthClient,
		cache:              cfg.Cache,
		limiter:            cfg.Limiter,
		authMissRule:       authMissRule,
		apiKeyCacheTTL:     apiKeyTTL,
		membershipCacheTTL: membershipTTL,
		now:                nowFn,
		policies:           middleware.DefaultRPCPolicies(),
	}, nil
}

// IsProcedureAllowed reports whether procedure is explicitly listed in
// middleware.DefaultRPCPolicies().
func (a *Authenticator) IsProcedureAllowed(procedure string) (middleware.RPCPolicy, bool) {
	policy, ok := a.policies[procedure]
	return policy, ok
}

// CheckPolicyMiddleware rejects any Connect-Go procedure not explicitly listed
// in middleware.DefaultRPCPolicies() (blocking all internal-only RPCs even in
// AuthModeDisabled).
func (a *Authenticator) CheckPolicyMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := a.IsProcedureAllowed(r.URL.Path); !ok {
			writeConnectError(w, http.StatusForbidden, connectCodePermissionDenied, "procedure is not exposed")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Middleware authenticates, authorizes, and attaches signed internal headers
// for Connect-Go RPC requests allowed by CheckPolicyMiddleware.
func (a *Authenticator) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		procedure := r.URL.Path
		policy, ok := a.policies[procedure]
		if !ok {
			writeConnectError(w, http.StatusForbidden, connectCodePermissionDenied, "procedure is not exposed")
			return
		}

		// Always drop any residual internal headers before re-signing.
		deleteInternalHeaders(r.Header)

		if a.mode == middleware.AuthModeDisabled {
			principal := middleware.Principal{
				OrgID:      a.defaultTenantID,
				Role:       middleware.RoleOwner,
				AuthMethod: middleware.AuthMethodDisabled,
			}
			if strings.TrimSpace(a.secret) != "" {
				if err := a.applySignedHeaders(r.Header, procedure, policy.Access == middleware.AccessPublic, principal); err != nil {
					slog.ErrorContext(r.Context(), "failed to sign internal headers",
						slog.String("procedure", procedure),
						slog.Any("error", err),
					)
					writeConnectError(w, http.StatusInternalServerError, connectCodeInternal, "authentication error")
					return
				}
			}
			ctx := middleware.WithPrincipal(r.Context(), principal)
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		if policy.Access == middleware.AccessPublic {
			if err := a.applySignedHeaders(r.Header, procedure, true, middleware.Principal{}); err != nil {
				slog.ErrorContext(r.Context(), "failed to sign internal service headers",
					slog.String("procedure", procedure),
					slog.Any("error", err),
				)
				writeConnectError(w, http.StatusInternalServerError, connectCodeInternal, "authentication error")
				return
			}
			next.ServeHTTP(w, r)
			return
		}

		token, hasToken := extractBearerTokenStrict(r.Header)
		if !hasToken {
			writeConnectError(w, http.StatusUnauthorized, connectCodeUnauthenticated, "missing or malformed bearer token")
			return
		}

		requestedOrgID, validOrgHeader := extractRequestedOrgID(r.Header, policy.Access)
		if !validOrgHeader {
			writeConnectError(w, http.StatusBadRequest, connectCodeInvalidArgument, "duplicate X-Org-ID header")
			return
		}

		clientIP := ClientIPFromContext(r.Context())
		if clientIP == "" {
			clientIP = fallbackPeerString(r.RemoteAddr)
		}

		principal, apiKeyHash, err := a.authenticateBearer(r.Context(), procedure, clientIP, token, requestedOrgID)
		if err != nil {
			writeAuthError(r.Context(), w, procedure, err)
			return
		}

		if err := authorizePolicy(procedure, principal, requestedOrgID, policy); err != nil {
			writeAuthError(r.Context(), w, procedure, err)
			return
		}

		if err := a.applySignedHeaders(r.Header, procedure, false, principal); err != nil {
			slog.ErrorContext(r.Context(), "failed to sign internal principal headers",
				slog.String("procedure", procedure),
				slog.Any("error", err),
			)
			writeConnectError(w, http.StatusInternalServerError, connectCodeInternal, "authentication error")
			return
		}

		// Strip raw bearer credentials before proxying to internal services.
		r.Header.Del(middleware.HeaderAuthorization)

		ctx := middleware.WithPrincipal(r.Context(), principal)
		if apiKeyHash != "" {
			ctx = WithAPIKeyHash(ctx, apiKeyHash)
		}

		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (a *Authenticator) applySignedHeaders(dst http.Header, procedure string, serviceOnly bool, p middleware.Principal) error {
	var (
		signed http.Header
		err    error
	)
	if serviceOnly {
		signed, err = middleware.SignInternalService(a.secret, gatewayServiceName, procedure, a.now())
	} else {
		signed, err = middleware.SignInternalPrincipal(a.secret, gatewayServiceName, procedure, p, a.now())
	}
	if err != nil {
		return err
	}

	deleteInternalHeaders(dst)
	for key, vals := range signed {
		for _, v := range vals {
			dst.Add(key, v)
		}
	}
	return nil
}

type cachedAPIKeyEntry struct {
	UserID     string            `json:"user_id"`
	OrgID      string            `json:"org_id"`
	Scopes     []string          `json:"scopes,omitempty"`
	AuthMethod string            `json:"auth_method"`
	Claims     map[string]string `json:"claims,omitempty"`
	ExpiresAt  time.Time         `json:"expires_at"`
}

type cachedJWTEntry struct {
	UserID     string            `json:"user_id"`
	SessionID  string            `json:"session_id"`
	AuthMethod string            `json:"auth_method"`
	Claims     map[string]string `json:"claims,omitempty"`
	ExpiresAt  time.Time         `json:"expires_at"`
}

type cachedSessionEntry struct {
	UserID    string    `json:"user_id"`
	SessionID string    `json:"session_id"`
	ExpiresAt time.Time `json:"expires_at"`
}

type cachedMembershipEntry struct {
	OrgID     string    `json:"org_id"`
	UserID    string    `json:"user_id"`
	Role      string    `json:"role"`
	ExpiresAt time.Time `json:"expires_at"`
}

type rateLimitExceededError struct {
	retryAfter time.Duration
}

func (e *rateLimitExceededError) Error() string {
	return fmt.Sprintf("rate limit exceeded; retry after %ds", retryAfterSeconds(e.retryAfter))
}

func (a *Authenticator) checkAuthMissRateLimit(ctx context.Context, procedure, clientIP string) error {
	if a.limiter == nil {
		return nil
	}
	if clientIP == "" {
		clientIP = "unknown"
	}
	key := "gw:auth_miss_ip:" + clientIP

	allowed, retryAfter, err := a.limiter.Allow(ctx, key, a.authMissRule.Limit, a.authMissRule.Window)
	if err != nil {
		// Fail open on limiter backend outages, matching Allow/PublicAuthRateLimit.
		slog.ErrorContext(ctx, "gateway auth cache-miss rate limiter check failed",
			slog.String("procedure", procedure),
			slog.String("rate_limit_key", key),
			slog.Any("error", err),
		)
		return nil
	}
	if allowed {
		return nil
	}

	slog.WarnContext(ctx, "gateway auth cache-miss rate limit exceeded",
		slog.String("procedure", procedure),
		slog.String("rate_limit_key", key),
		slog.Int("limit", a.authMissRule.Limit),
		slog.Duration("window", a.authMissRule.Window),
		slog.Int("retry_after_seconds", retryAfterSeconds(retryAfter)),
	)
	return &rateLimitExceededError{retryAfter: retryAfter}
}

func (a *Authenticator) authenticateBearer(
	ctx context.Context,
	procedure string,
	clientIP string,
	token string,
	requestedOrgID string,
) (principal middleware.Principal, apiKeyHash string, err error) {
	if strings.HasPrefix(token, apiKeyPrefixAny) {
		keyHash := sha256Hex(token)
		if cached, hit := a.lookupCachedAPIKey(ctx, keyHash); hit {
			if requestedOrgID != "" && !strings.EqualFold(requestedOrgID, cached.OrgID) {
				return middleware.Principal{}, "", connect.NewError(
					connect.CodePermissionDenied,
					errors.New("api key is not authorized for the requested organization"),
				)
			}
			return cached, keyHash, nil
		}

		if err := a.checkAuthMissRateLimit(ctx, procedure, clientIP); err != nil {
			return middleware.Principal{}, "", err
		}

		verified, err := a.callAuthenticateBearer(ctx, token, requestedOrgID)
		if err != nil {
			return middleware.Principal{}, "", err
		}
		if verified.AuthMethod == middleware.AuthMethodAPIKey && strings.TrimSpace(verified.OrgID) != "" {
			a.storeCachedAPIKey(ctx, procedure, keyHash, verified)
			return verified, keyHash, nil
		}
		return verified, keyHash, nil
	}

	tokenHash := sha256Hex(token)
	if cached, hit := a.lookupCachedJWT(ctx, tokenHash, requestedOrgID); hit {
		return cached, "", nil
	}

	if err := a.checkAuthMissRateLimit(ctx, procedure, clientIP); err != nil {
		return middleware.Principal{}, "", err
	}

	verified, err := a.callAuthenticateBearer(ctx, token, requestedOrgID)
	if err != nil {
		return middleware.Principal{}, "", err
	}
	if verified.AuthMethod == middleware.AuthMethodJWT {
		a.storeCachedJWT(ctx, procedure, token, tokenHash, requestedOrgID, verified)
	}
	return verified, "", nil
}

func (a *Authenticator) callAuthenticateBearer(
	ctx context.Context,
	token string,
	requestedOrgID string,
) (middleware.Principal, error) {
	if a.authClient == nil {
		return middleware.Principal{}, connect.NewError(connect.CodeInternal, errors.New("authentication service is unavailable"))
	}

	req := &authv1.AuthenticateBearerRequest{
		Token: token,
	}
	if requestedOrgID != "" {
		req.RequestedOrgId = new(requestedOrgID)
	}

	resp, err := a.authClient.AuthenticateBearer(ctx, connect.NewRequest(req))
	if err != nil {
		return middleware.Principal{}, err
	}

	msg := resp.Msg
	if msg == nil {
		return middleware.Principal{}, connect.NewError(connect.CodeInternal, errors.New("authentication returned empty response"))
	}

	return middleware.Principal{
		UserID:     strings.TrimSpace(msg.GetUserId()),
		OrgID:      strings.TrimSpace(msg.GetOrgId()),
		SessionID:  strings.TrimSpace(msg.GetSessionId()),
		Role:       strings.TrimSpace(msg.GetRole()),
		Scopes:     slices.Clone(msg.GetScopes()),
		AuthMethod: strings.TrimSpace(msg.GetAuthMethod()),
		Claims:     cloneClaims(msg.GetClaims()),
	}, nil
}

func (a *Authenticator) lookupCachedAPIKey(ctx context.Context, keyHash string) (middleware.Principal, bool) {
	if a.cache == nil {
		return middleware.Principal{}, false
	}
	raw, found, err := a.cache.Get(ctx, ratelimit.APIKeyCacheKey(keyHash))
	if err != nil {
		slog.WarnContext(ctx, "failed to read api key auth cache", slog.Any("error", err))
		return middleware.Principal{}, false
	}
	if !found {
		return middleware.Principal{}, false
	}

	var entry cachedAPIKeyEntry
	if err := json.Unmarshal(raw, &entry); err != nil {
		return middleware.Principal{}, false
	}
	if !a.now().Before(entry.ExpiresAt) || entry.OrgID == "" || entry.AuthMethod != middleware.AuthMethodAPIKey {
		return middleware.Principal{}, false
	}

	return middleware.Principal{
		UserID:     entry.UserID,
		OrgID:      entry.OrgID,
		Scopes:     slices.Clone(entry.Scopes),
		AuthMethod: entry.AuthMethod,
		Claims:     cloneClaims(entry.Claims),
	}, true
}

func (a *Authenticator) storeCachedAPIKey(ctx context.Context, procedure, keyHash string, p middleware.Principal) {
	if a.cache == nil {
		return
	}
	entry := cachedAPIKeyEntry{
		UserID:     p.UserID,
		OrgID:      p.OrgID,
		Scopes:     slices.Clone(p.Scopes),
		AuthMethod: p.AuthMethod,
		Claims:     cloneClaims(p.Claims),
		ExpiresAt:  a.now().Add(a.apiKeyCacheTTL),
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return
	}
	if err := a.cache.Set(ctx, ratelimit.APIKeyCacheKey(keyHash), data, a.apiKeyCacheTTL); err != nil {
		slog.WarnContext(ctx, "failed to populate api key auth cache",
			slog.String("procedure", procedure),
			slog.Any("error", err),
		)
	}
}

func (a *Authenticator) lookupCachedJWT(ctx context.Context, tokenHash, requestedOrgID string) (middleware.Principal, bool) {
	if a.cache == nil {
		return middleware.Principal{}, false
	}
	now := a.now()

	rawJWT, found, err := a.cache.Get(ctx, jwtCacheKeyPrefix+tokenHash)
	if err != nil {
		slog.WarnContext(ctx, "failed to read jwt auth cache", slog.Any("error", err))
		return middleware.Principal{}, false
	}
	if !found {
		return middleware.Principal{}, false
	}

	var jwtEntry cachedJWTEntry
	if err := json.Unmarshal(rawJWT, &jwtEntry); err != nil {
		return middleware.Principal{}, false
	}
	if jwtEntry.SessionID == "" || jwtEntry.UserID == "" || !now.Before(jwtEntry.ExpiresAt) {
		return middleware.Principal{}, false
	}

	// Verify the session marker key is still present so Logout invalidations
	// (which delete the raw sessionID key) take effect immediately.
	rawSession, found, err := a.cache.Get(ctx, jwtEntry.SessionID)
	if err != nil {
		slog.WarnContext(ctx, "failed to read session auth cache", slog.Any("error", err))
		return middleware.Principal{}, false
	}
	if !found {
		return middleware.Principal{}, false
	}

	var sessionEntry cachedSessionEntry
	if err := json.Unmarshal(rawSession, &sessionEntry); err != nil {
		return middleware.Principal{}, false
	}
	if !now.Before(sessionEntry.ExpiresAt) || sessionEntry.UserID != jwtEntry.UserID || sessionEntry.SessionID != jwtEntry.SessionID {
		return middleware.Principal{}, false
	}

	principal := middleware.Principal{
		UserID:     jwtEntry.UserID,
		SessionID:  jwtEntry.SessionID,
		AuthMethod: jwtEntry.AuthMethod,
		Claims:     cloneClaims(jwtEntry.Claims),
	}

	if requestedOrgID == "" {
		return principal, true
	}

	// Membership cache keys are lowercased to match auth_db UUID formatting
	// published on membership invalidation events.
	memKey := ratelimit.MembershipCacheKey(strings.ToLower(requestedOrgID), strings.ToLower(jwtEntry.UserID))
	rawMem, found, err := a.cache.Get(ctx, memKey)
	if err != nil {
		slog.WarnContext(ctx, "failed to read membership auth cache", slog.Any("error", err))
		return middleware.Principal{}, false
	}
	if !found {
		return middleware.Principal{}, false
	}

	var memEntry cachedMembershipEntry
	if err := json.Unmarshal(rawMem, &memEntry); err != nil {
		return middleware.Principal{}, false
	}
	if !now.Before(memEntry.ExpiresAt) ||
		!strings.EqualFold(memEntry.OrgID, requestedOrgID) ||
		memEntry.UserID != jwtEntry.UserID ||
		memEntry.Role == "" {
		return middleware.Principal{}, false
	}

	principal.OrgID = memEntry.OrgID
	principal.Role = memEntry.Role
	return principal, true
}

func (a *Authenticator) storeCachedJWT(
	ctx context.Context,
	procedure string,
	rawToken string,
	tokenHash string,
	requestedOrgID string,
	p middleware.Principal,
) {
	if a.cache == nil || p.SessionID == "" || p.UserID == "" {
		return
	}

	exp, ok := parseJWTExpiry(rawToken)
	if !ok {
		return
	}

	now := a.now()
	remaining := exp.Sub(now)
	if remaining <= 0 {
		return
	}
	ttl := min(a.membershipCacheTTL, remaining)
	expiresAt := now.Add(ttl)

	sessionBytes, err := json.Marshal(cachedSessionEntry{
		UserID:    p.UserID,
		SessionID: p.SessionID,
		ExpiresAt: expiresAt,
	})
	if err != nil {
		return
	}

	// Write the session marker first; lookup requires both session and jwt keys.
	if err := a.cache.Set(ctx, p.SessionID, sessionBytes, ttl); err != nil {
		slog.WarnContext(ctx, "failed to populate session auth cache",
			slog.String("procedure", procedure),
			slog.Any("error", err),
		)
		return
	}

	jwtBytes, err := json.Marshal(cachedJWTEntry{
		UserID:     p.UserID,
		SessionID:  p.SessionID,
		AuthMethod: p.AuthMethod,
		Claims:     cloneClaims(p.Claims),
		ExpiresAt:  expiresAt,
	})
	if err != nil {
		return
	}
	if err := a.cache.Set(ctx, jwtCacheKeyPrefix+tokenHash, jwtBytes, ttl); err != nil {
		slog.WarnContext(ctx, "failed to populate jwt auth cache",
			slog.String("procedure", procedure),
			slog.Any("error", err),
		)
		return
	}

	if requestedOrgID != "" && p.OrgID != "" && p.Role != "" {
		memBytes, err := json.Marshal(cachedMembershipEntry{
			OrgID:     p.OrgID,
			UserID:    p.UserID,
			Role:      p.Role,
			ExpiresAt: expiresAt,
		})
		if err != nil {
			return
		}
		memKey := ratelimit.MembershipCacheKey(strings.ToLower(p.OrgID), strings.ToLower(p.UserID))
		if err := a.cache.Set(ctx, memKey, memBytes, ttl); err != nil {
			slog.WarnContext(ctx, "failed to populate membership auth cache",
				slog.String("procedure", procedure),
				slog.Any("error", err),
			)
		}
	}
}

func authorizePolicy(
	procedure string,
	principal middleware.Principal,
	requestedOrgID string,
	policy middleware.RPCPolicy,
) error {
	switch policy.Access {
	case middleware.AccessPublic:
		return nil

	case middleware.AccessAuthenticated:
		if strings.TrimSpace(principal.UserID) == "" {
			return connect.NewError(connect.CodeUnauthenticated, errors.New("authenticated user is required"))
		}
		if principal.AuthMethod == middleware.AuthMethodAPIKey && !policy.AllowAPIKey {
			return connect.NewError(connect.CodePermissionDenied, errors.New("api key is not permitted for this procedure"))
		}
		return nil

	case middleware.AccessOrg:
		if strings.TrimSpace(principal.OrgID) == "" {
			if requestedOrgID == "" {
				return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("%s header is required", middleware.HeaderOrgID))
			}
			return connect.NewError(connect.CodePermissionDenied, errors.New("caller is not authorized for the requested organization"))
		}

		if principal.AuthMethod == middleware.AuthMethodAPIKey {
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
		return connect.NewError(connect.CodePermissionDenied, fmt.Errorf("procedure %q access policy denied", procedure))
	}
}

func extractBearerTokenStrict(header http.Header) (string, bool) {
	if header == nil {
		return "", false
	}
	values := header.Values(middleware.HeaderAuthorization)
	if len(values) != 1 {
		return "", false
	}

	raw := strings.TrimSpace(values[0])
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

func extractRequestedOrgID(header http.Header, access middleware.AccessLevel) (string, bool) {
	if access == middleware.AccessAuthenticated {
		return "", true
	}
	values := header.Values(middleware.HeaderOrgID)
	if len(values) == 0 {
		return "", true
	}
	if len(values) > 1 {
		return "", false
	}
	return strings.TrimSpace(values[0]), true
}

func parseJWTExpiry(rawToken string) (time.Time, bool) {
	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 {
		return time.Time{}, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}, false
	}
	var claims struct {
		Exp int64 `json:"exp"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil || claims.Exp <= 0 {
		return time.Time{}, false
	}
	return time.Unix(claims.Exp, 0).UTC(), true
}

func writeAuthError(ctx context.Context, w http.ResponseWriter, procedure string, err error) {
	if rlErr, ok := errors.AsType[*rateLimitExceededError](err); ok {
		writeRateLimitError(w, rlErr.retryAfter)
		return
	}

	if connectErr, ok := errors.AsType[*connect.Error](err); ok {
		switch connectErr.Code() {
		case connect.CodeInvalidArgument:
			writeConnectError(w, http.StatusBadRequest, connectCodeInvalidArgument, connectErr.Message())
		case connect.CodeUnauthenticated:
			writeConnectError(w, http.StatusUnauthorized, connectCodeUnauthenticated, connectErr.Message())
		case connect.CodePermissionDenied:
			writeConnectError(w, http.StatusForbidden, connectCodePermissionDenied, connectErr.Message())
		case connect.CodeResourceExhausted:
			writeConnectError(w, http.StatusTooManyRequests, connectCodeResourceExhausted, connectErr.Message())
		case connect.CodeDeadlineExceeded:
			writeConnectError(w, http.StatusGatewayTimeout, connectCodeDeadlineExceeded, "authentication timed out")
		case connect.CodeUnavailable:
			writeConnectError(w, http.StatusServiceUnavailable, connectCodeUnavailable, "authentication service unavailable")
		default:
			slog.ErrorContext(ctx, "gateway authentication error",
				slog.String("procedure", procedure),
				slog.String("connect_code", connectErr.Code().String()),
				slog.Any("error", connectErr),
			)
			writeConnectError(w, http.StatusInternalServerError, connectCodeInternal, "authentication error")
		}
		return
	}

	if errors.Is(err, context.DeadlineExceeded) {
		writeConnectError(w, http.StatusGatewayTimeout, connectCodeDeadlineExceeded, "authentication timed out")
		return
	}

	slog.ErrorContext(ctx, "gateway authentication failed",
		slog.String("procedure", procedure),
		slog.Any("error", err),
	)
	writeConnectError(w, http.StatusInternalServerError, connectCodeInternal, "authentication error")
}

func sha256Hex(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func cloneClaims(claims map[string]string) map[string]string {
	if len(claims) == 0 {
		return nil
	}
	return maps.Clone(claims)
}

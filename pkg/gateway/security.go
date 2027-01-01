// Package gateway implements the public HTTP/Connect-Go API gateway providing
// browser security headers, strict CORS, trusted-proxy client IP extraction,
// sliding-window rate limiting, cached remote authentication with RBAC and
// HMAC principal signing, HttpOnly refresh-token cookie bridging, and
// streaming-safe reverse proxying to internal domain services.
package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/firstaxel/monitoring/pkg/middleware"
	"github.com/firstaxel/monitoring/pkg/ratelimit"
)

const (
	// DefaultPublicAuthRateLimit is the default per-IP sliding-window limit for
	// public authentication RPCs.
	DefaultPublicAuthRateLimit = 20
	// DefaultPublicAuthRateWindow is the default sliding window for public
	// authentication RPC rate limiting.
	DefaultPublicAuthRateWindow = time.Minute

	// DefaultAuthenticatedRateLimit is the default per-principal sliding-window
	// limit for authenticated RPCs.
	DefaultAuthenticatedRateLimit = 300
	// DefaultAuthenticatedRateWindow is the default sliding window for
	// authenticated RPC rate limiting.
	DefaultAuthenticatedRateWindow = time.Minute

	// DefaultAuthMissRateLimit is the default per-IP sliding-window limit on
	// bearer authentication cache misses forwarded to AuthService.AuthenticateBearer.
	DefaultAuthMissRateLimit = 60
	// DefaultAuthMissRateWindow is the default sliding window for per-IP bearer
	// authentication cache-miss rate limiting.
	DefaultAuthMissRateWindow = time.Minute

	// DefaultMaxBodyBytes is the default request body size cap (4 MiB) enforced
	// on non-streaming RPC routes.
	DefaultMaxBodyBytes int64 = 4 << 20
	// StripeWebhookMaxBodyBytes is the request body size cap (1 MiB) enforced on
	// POST /webhooks/stripe.
	StripeWebhookMaxBodyBytes int64 = 1 << 20

	internalHeaderPrefix = "x-internal-"
	headerRetryAfter     = "Retry-After"
	corsAllowMethods     = "POST, GET, OPTIONS"
	corsAllowHeaders     = "Authorization, Content-Type, Connect-Protocol-Version, Connect-Timeout-Ms, Connect-Content-Encoding, Connect-Accept-Encoding, X-Org-ID, X-Request-ID, X-Auth-Cookie-Mode"
	corsExposeHeaders    = "Connect-Protocol-Version, Connect-Content-Encoding, Connect-Accept-Encoding, X-Request-ID, Retry-After, X-Org-ID"
	corsMaxAge           = "7200"

	contentSecurityPolicy = "default-src 'none'; frame-ancestors 'none'"
	permissionsPolicy     = "camera=(), microphone=(), geolocation=()"
	referrerPolicy        = "strict-origin-when-cross-origin"
	hstsValue             = "max-age=63072000; includeSubDomains"

	connectCodeInvalidArgument   = "invalid_argument"
	connectCodeUnauthenticated   = "unauthenticated"
	connectCodePermissionDenied  = "permission_denied"
	connectCodeNotFound          = "not_found"
	connectCodeResourceExhausted = "resource_exhausted"
	connectCodeInternal          = "internal"
	connectCodeUnavailable       = "unavailable"
	connectCodeDeadlineExceeded  = "deadline_exceeded"
)

type clientIPContextKey struct{}

// WithClientIP returns a child context storing the validated client IP.
func WithClientIP(ctx context.Context, ip string) context.Context {
	return context.WithValue(ctx, clientIPContextKey{}, strings.TrimSpace(ip))
}

// ClientIPFromContext returns the validated client IP extracted by
// ClientIPMiddleware, or empty string if absent.
func ClientIPFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	ip, _ := ctx.Value(clientIPContextKey{}).(string)
	return ip
}

// StripInternalHeaders removes all inbound internal authentication headers and
// trailers (any header matching X-Internal-* case-insensitively) before any
// downstream handler inspects the request.
func StripInternalHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		deleteInternalHeaders(r.Header)
		deleteInternalHeaders(r.Trailer)
		next.ServeHTTP(w, r)
	})
}

func deleteInternalHeaders(h http.Header) {
	if h == nil {
		return
	}

	var toDelete []string
	for key := range h {
		if isInternalHeader(key) {
			toDelete = append(toDelete, key)
		}
	}
	for _, key := range toDelete {
		h.Del(key)
	}
}

func isInternalHeader(key string) bool {
	return strings.EqualFold(key, middleware.HeaderInternalPrincipal) ||
		strings.EqualFold(key, middleware.HeaderInternalTimestamp) ||
		strings.EqualFold(key, middleware.HeaderInternalSignature) ||
		strings.EqualFold(key, middleware.HeaderInternalService) ||
		strings.HasPrefix(strings.ToLower(key), internalHeaderPrefix)
}

// SecurityHeaders applies baseline browser security headers to every response,
// adding Strict-Transport-Security when the request arrived over TLS or via a
// trusted proxy forwarding X-Forwarded-Proto: https.
func SecurityHeaders(trustedProxies *ClientIPExtractor, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w.Header(), isHTTPSRequest(r, trustedProxies))
		next.ServeHTTP(w, r)
	})
}

func setSecurityHeaders(h http.Header, isHTTPS bool) {
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", referrerPolicy)
	h.Set("Permissions-Policy", permissionsPolicy)
	h.Set("Content-Security-Policy", contentSecurityPolicy)
	if isHTTPS {
		h.Set("Strict-Transport-Security", hstsValue)
	}
}

func deleteSecurityHeaders(h http.Header) {
	if h == nil {
		return
	}
	h.Del("X-Content-Type-Options")
	h.Del("X-Frame-Options")
	h.Del("Referrer-Policy")
	h.Del("Permissions-Policy")
	h.Del("Content-Security-Policy")
	h.Del("Strict-Transport-Security")
}

// OriginAllowlist enforces strict CORS and CSRF Origin validation against the
// configured CORS_ALLOWED_ORIGINS list.
type OriginAllowlist struct {
	exact         map[string]struct{}
	allowWildcard bool
}

// NewOriginAllowlist constructs an OriginAllowlist from raw origin strings.
// Trailing slashes and surrounding whitespace are trimmed.
func NewOriginAllowlist(origins []string) *OriginAllowlist {
	allowlist := &OriginAllowlist{
		exact: make(map[string]struct{}, len(origins)),
	}
	for _, raw := range origins {
		normalized := normalizeOrigin(raw)
		if normalized == "" {
			continue
		}
		if normalized == "*" {
			allowlist.allowWildcard = true
			continue
		}
		allowlist.exact[normalized] = struct{}{}
	}
	return allowlist
}

// IsCORSAllowed reports whether origin is permitted for CORS responses,
// returning whether the match was explicit (non-wildcard) so callers never
// combine wildcard "*" with Access-Control-Allow-Credentials: true.
func (a *OriginAllowlist) IsCORSAllowed(origin string) (allowed bool, explicit bool) {
	if a == nil {
		return false, false
	}
	normalized := normalizeOrigin(origin)
	if normalized == "" {
		return false, false
	}
	if _, ok := a.exact[normalized]; ok {
		return true, true
	}
	if a.allowWildcard && !strings.EqualFold(normalized, "null") {
		return true, false
	}
	return false, false
}

// IsExplicitlyAllowed reports whether origin exactly matches a non-wildcard
// entry in the allowlist. Cookie-authenticated CSRF checks require an explicit
// match and reject wildcard "*" and "null".
func (a *OriginAllowlist) IsExplicitlyAllowed(origin string) bool {
	if a == nil {
		return false
	}
	normalized := normalizeOrigin(origin)
	if normalized == "" || strings.EqualFold(normalized, "null") {
		return false
	}
	_, ok := a.exact[normalized]
	return ok
}

func normalizeOrigin(raw string) string {
	return strings.TrimRight(strings.TrimSpace(raw), "/")
}

func singleOriginHeader(h http.Header) (origin string, valid bool) {
	values := h.Values("Origin")
	if len(values) == 0 {
		return "", true
	}
	if len(values) > 1 {
		return "", false
	}
	return strings.TrimSpace(values[0]), true
}

// CORS enforces strict CORS headers and OPTIONS preflight handling using
// allowlist. Wildcard "*" is never paired with credentials.
func CORS(allowlist *OriginAllowlist, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		addVary(h, "Origin")
		addVary(h, "Access-Control-Request-Method")
		addVary(h, "Access-Control-Request-Headers")

		origin, validOrigin := singleOriginHeader(r.Header)
		isPreflight := r.Method == http.MethodOptions &&
			(r.Header.Get("Access-Control-Request-Method") != "" || origin != "" || !validOrigin)

		if !validOrigin {
			if isPreflight {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
			return
		}

		allowed, explicit := allowlist.IsCORSAllowed(origin)
		if allowed {
			if explicit {
				h.Set("Access-Control-Allow-Origin", origin)
				h.Set("Access-Control-Allow-Credentials", "true")
			} else {
				h.Set("Access-Control-Allow-Origin", "*")
			}
			h.Set("Access-Control-Expose-Headers", corsExposeHeaders)
		}

		if isPreflight {
			if !allowed {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			h.Set("Access-Control-Allow-Methods", corsAllowMethods)
			h.Set("Access-Control-Allow-Headers", corsAllowHeaders)
			h.Set("Access-Control-Max-Age", corsMaxAge)
			w.WriteHeader(http.StatusNoContent)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func addVary(h http.Header, value string) {
	for _, existing := range h.Values("Vary") {
		for token := range strings.SplitSeq(existing, ",") {
			if strings.EqualFold(strings.TrimSpace(token), value) {
				return
			}
		}
	}
	h.Add("Vary", value)
}

// ClientIPExtractor extracts the client IP address from requests while trusting
// forwarding headers only when the immediate peer belongs to TRUSTED_PROXIES.
type ClientIPExtractor struct {
	trusted []netip.Prefix
}

// NewClientIPExtractor parses a comma-separated list of proxy IPs or CIDRs.
func NewClientIPExtractor(raw string) (*ClientIPExtractor, error) {
	var trusted []netip.Prefix
	for part := range strings.SplitSeq(raw, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		if strings.Contains(trimmed, "/") {
			prefix, err := netip.ParsePrefix(trimmed)
			if err != nil {
				return nil, fmt.Errorf("gateway: invalid trusted proxy cidr %q: %w", trimmed, err)
			}
			addr := prefix.Addr().Unmap()
			bits := prefix.Bits()
			if prefix.Addr().Is4In6() {
				bits -= 96
			}
			if bits < 0 {
				bits = 0
			}
			trusted = append(trusted, netip.PrefixFrom(addr, bits).Masked())
			continue
		}

		addr, err := netip.ParseAddr(trimmed)
		if err != nil {
			return nil, fmt.Errorf("gateway: invalid trusted proxy ip %q: %w", trimmed, err)
		}
		unmapped := addr.Unmap()
		trusted = append(trusted, netip.PrefixFrom(unmapped, unmapped.BitLen()))
	}

	return &ClientIPExtractor{trusted: trusted}, nil
}

// IsTrustedPeer reports whether r.RemoteAddr belongs to the configured trusted
// proxy list. When no trusted proxies are configured, it always returns false.
func (e *ClientIPExtractor) IsTrustedPeer(r *http.Request) bool {
	if e == nil || len(e.trusted) == 0 || r == nil {
		return false
	}
	addr, ok := parsePeerAddr(r.RemoteAddr)
	if !ok {
		return false
	}
	return e.isTrustedAddr(addr)
}

func (e *ClientIPExtractor) isTrustedAddr(addr netip.Addr) bool {
	unmapped := addr.Unmap()
	for _, prefix := range e.trusted {
		if prefix.Contains(unmapped) {
			return true
		}
	}
	return false
}

// Extract returns the validated client IP for r. Forwarding headers are
// ignored unless r.RemoteAddr matches a configured trusted proxy.
func (e *ClientIPExtractor) Extract(r *http.Request) string {
	if r == nil {
		return "unknown"
	}
	peerAddr, hasPeer := parsePeerAddr(r.RemoteAddr)
	if !hasPeer {
		return fallbackPeerString(r.RemoteAddr)
	}
	if e == nil || len(e.trusted) == 0 || !e.isTrustedAddr(peerAddr) {
		return peerAddr.String()
	}

	var hops []netip.Addr
	for _, headerVal := range r.Header.Values("X-Forwarded-For") {
		for token := range strings.SplitSeq(headerVal, ",") {
			if addr, ok := parseIPToken(token); ok {
				hops = append(hops, addr)
			}
		}
	}

	// Walk right-to-left skipping trusted proxies so clients cannot spoof
	// leftmost X-Forwarded-For entries.
	for i := len(hops) - 1; i >= 0; i-- {
		if !e.isTrustedAddr(hops[i]) {
			return hops[i].String()
		}
	}
	if len(hops) > 0 {
		return hops[0].String()
	}

	if realIP, ok := parseIPToken(r.Header.Get("X-Real-IP")); ok {
		return realIP.String()
	}

	return peerAddr.String()
}

func parsePeerAddr(remoteAddr string) (netip.Addr, bool) {
	trimmed := strings.TrimSpace(remoteAddr)
	if trimmed == "" {
		return netip.Addr{}, false
	}
	if host, _, err := net.SplitHostPort(trimmed); err == nil {
		trimmed = host
	}
	return parseIPToken(trimmed)
}

func parseIPToken(raw string) (netip.Addr, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func fallbackPeerString(remoteAddr string) string {
	trimmed := strings.TrimSpace(remoteAddr)
	if trimmed == "" {
		return "unknown"
	}
	if host, _, err := net.SplitHostPort(trimmed); err == nil && strings.TrimSpace(host) != "" {
		return strings.TrimSpace(host)
	}
	return trimmed
}

// ClientIPMiddleware resolves the validated client IP and stores it in context.
func ClientIPMiddleware(extractor *ClientIPExtractor, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := extractor.Extract(r)
		next.ServeHTTP(w, r.WithContext(WithClientIP(r.Context(), ip)))
	})
}

func isHTTPSRequest(r *http.Request, trustedProxies *ClientIPExtractor) bool {
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	if trustedProxies != nil && trustedProxies.IsTrustedPeer(r) {
		proto := firstCommaToken(r.Header.Get("X-Forwarded-Proto"))
		return strings.EqualFold(proto, "https")
	}
	return false
}

func firstCommaToken(raw string) string {
	token, _, _ := strings.Cut(raw, ",")
	return strings.TrimSpace(token)
}

var publicAuthRateLimitProcedures = []string{
	"/auth.v1.AuthService/Login",
	"/auth.v1.AuthService/Register",
	"/auth.v1.AuthService/RefreshToken",
	"/auth.v1.AuthService/OAuthCallback",
	"/auth.v1.AuthService/VerifyEmail",
	"/auth.v1.AuthService/StartDeviceAuth",
	"/auth.v1.AuthService/PollDeviceAuth",
}

// IsPublicAuthRateLimitProcedure reports whether procedure uses the stricter
// per-IP brute-force rate limit.
func IsPublicAuthRateLimitProcedure(procedure string) bool {
	return slices.Contains(publicAuthRateLimitProcedures, procedure)
}

// RateLimitRule defines a sliding-window request limit.
type RateLimitRule struct {
	Limit  int
	Window time.Duration
}

// PublicAuthRateLimit enforces a per-IP sliding-window limit on public
// authentication RPCs to mitigate credential stuffing and brute-force attacks.
func PublicAuthRateLimit(limiter ratelimit.Limiter, rule RateLimitRule, next http.Handler) http.Handler {
	if rule.Limit <= 0 {
		rule.Limit = DefaultPublicAuthRateLimit
	}
	if rule.Window <= 0 {
		rule.Window = DefaultPublicAuthRateWindow
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if limiter == nil || !IsPublicAuthRateLimitProcedure(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}

		ip := ClientIPFromContext(r.Context())
		if ip == "" {
			ip = fallbackPeerString(r.RemoteAddr)
		}
		key := "gw:auth_ip:" + ip

		if !allowRequest(r.Context(), w, limiter, r.URL.Path, key, rule) {
			return
		}

		next.ServeHTTP(w, r)
	})
}

// AuthenticatedRateLimit enforces a per-org, per-API-key-hash, or per-user
// sliding-window limit on authenticated Connect-Go RPCs.
func AuthenticatedRateLimit(limiter ratelimit.Limiter, rule RateLimitRule, next http.Handler) http.Handler {
	if rule.Limit <= 0 {
		rule.Limit = DefaultAuthenticatedRateLimit
	}
	if rule.Window <= 0 {
		rule.Window = DefaultAuthenticatedRateWindow
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if limiter == nil || IsPublicAuthRateLimitProcedure(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}

		principal, ok := middleware.PrincipalFromContext(r.Context())
		if !ok {
			next.ServeHTTP(w, r)
			return
		}

		key := authenticatedRateLimitKey(r.Context(), principal)
		if !allowRequest(r.Context(), w, limiter, r.URL.Path, key, rule) {
			return
		}

		next.ServeHTTP(w, r)
	})
}

func authenticatedRateLimitKey(ctx context.Context, p middleware.Principal) string {
	if p.AuthMethod == middleware.AuthMethodAPIKey {
		if keyHash := APIKeyHashFromContext(ctx); keyHash != "" {
			return "gw:api_key:" + keyHash
		}
	}
	if orgID := strings.TrimSpace(p.OrgID); orgID != "" {
		return "gw:org:" + strings.ToLower(orgID)
	}
	if userID := strings.TrimSpace(p.UserID); userID != "" {
		return "gw:user:" + strings.ToLower(userID)
	}
	if ip := ClientIPFromContext(ctx); ip != "" {
		return "gw:ip:" + ip
	}
	return "gw:anonymous"
}

func allowRequest(
	ctx context.Context,
	w http.ResponseWriter,
	limiter ratelimit.Limiter,
	procedure string,
	key string,
	rule RateLimitRule,
) bool {
	allowed, retryAfter, err := limiter.Allow(ctx, key, rule.Limit, rule.Window)
	if err != nil {
		// Fail open on limiter backend outages so transient Redis failures do
		// not block legitimate traffic, matching pkg/middleware/ratelimit.go.
		slog.ErrorContext(ctx, "gateway rate limiter check failed",
			slog.String("procedure", procedure),
			slog.String("rate_limit_key", key),
			slog.Any("error", err),
		)
		return true
	}

	if allowed {
		return true
	}

	retrySeconds := retryAfterSeconds(retryAfter)
	slog.WarnContext(ctx, "gateway rate limit exceeded",
		slog.String("procedure", procedure),
		slog.String("rate_limit_key", key),
		slog.Int("limit", rule.Limit),
		slog.Duration("window", rule.Window),
		slog.Int("retry_after_seconds", retrySeconds),
	)

	writeRateLimitError(w, retryAfter)
	return false
}

func retryAfterSeconds(retryAfter time.Duration) int {
	return max(int(math.Ceil(retryAfter.Seconds())), 1)
}

func writeRateLimitError(w http.ResponseWriter, retryAfter time.Duration) {
	retrySeconds := retryAfterSeconds(retryAfter)
	w.Header().Set(headerRetryAfter, strconv.Itoa(retrySeconds))
	writeConnectError(w, http.StatusTooManyRequests, connectCodeResourceExhausted,
		fmt.Sprintf("rate limit exceeded; retry after %ds", retrySeconds))
}

// BodySizeLimit caps the request body size on non-streaming routes using
// http.MaxBytesReader and rejects oversized Content-Length upfront.
func BodySizeLimit(maxBytes int64, isStreaming func(*http.Request) bool, connectFormat bool, next http.Handler) http.Handler {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBodyBytes
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body == nil || r.Body == http.NoBody || (isStreaming != nil && isStreaming(r)) {
			next.ServeHTTP(w, r)
			return
		}

		if r.ContentLength > maxBytes {
			writePayloadTooLarge(w, connectFormat)
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
		next.ServeHTTP(w, r)
	})
}

func writePayloadTooLarge(w http.ResponseWriter, connectFormat bool) {
	if connectFormat {
		writeConnectError(w, http.StatusRequestEntityTooLarge, connectCodeInvalidArgument, "request body too large")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusRequestEntityTooLarge)
	_, _ = w.Write([]byte(`{"error":"request body too large","status":413}` + "\n"))
}

type connectErrorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func writeConnectError(w http.ResponseWriter, status int, code, message string) {
	body, err := json.Marshal(connectErrorBody{
		Code:    code,
		Message: message,
	})
	if err != nil {
		body = []byte(`{"code":"internal","message":"internal error"}`)
		status = http.StatusInternalServerError
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func isMaxBytesError(err error) bool {
	_, ok := errors.AsType[*http.MaxBytesError](err)
	return ok
}

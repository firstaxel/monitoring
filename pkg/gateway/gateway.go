package gateway

import (
	"errors"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/firstaxel/monitoring/gen/auth/v1/authv1connect"
	"github.com/firstaxel/monitoring/gen/journal/v1/journalv1connect"
	"github.com/firstaxel/monitoring/pkg/bootstrap"
	"github.com/firstaxel/monitoring/pkg/handler"
	"github.com/firstaxel/monitoring/pkg/middleware"
	"github.com/firstaxel/monitoring/pkg/ratelimit"
	"github.com/firstaxel/monitoring/pkg/respond"
	"github.com/firstaxel/monitoring/pkg/telemetry"
)

const (
	authServicePrefix         = "/auth.v1.AuthService/"
	policyServicePrefix       = "/policy.v1.PolicyService/"
	journalServicePrefix      = "/journal.v1.RunService/"
	ingestServicePrefix       = "/ingest.v1.IngestService/"
	notificationServicePrefix = "/notification.v1.NotificationService/"
	billingServicePrefix      = "/billing.v1.BillingService/"
	stripeWebhookPath         = "/webhooks/stripe"
)

// Config configures the API gateway routes, security controls, rate limits, and
// authentication mode.
type Config struct {
	AuthMode               middleware.AuthMode
	DefaultTenantID        string
	InternalAuthSecret     string
	AuthServiceURL         string
	PolicyServiceURL       string
	JournalServiceURL      string
	NotificationServiceURL string
	BillingServiceURL      string
	BillingEnabled         bool
	CORSAllowedOrigins     []string
	TrustedProxies         string
	AuthCookieSecure       bool
	PublicAuthRateLimit    RateLimitRule
	AuthenticatedRateLimit RateLimitRule
	AuthMissRateLimit      RateLimitRule
	MaxBodyBytes           int64
	APIKeyCacheTTL         time.Duration
	MembershipCacheTTL     time.Duration
}

// Dependencies provides external collaborators wired into the gateway.
type Dependencies struct {
	AuthClient authv1connect.AuthServiceClient
	Limiter    ratelimit.Limiter
	Cache      ratelimit.Cache
	Telemetry  *telemetry.Provider
}

// Gateway is the public HTTP/Connect-Go entrypoint sitting in front of the
// private domain microservices.
type Gateway struct {
	handler     http.Handler
	readyPinger handler.Pinger
}

// New validates cfg and constructs a configured Gateway handler.
func New(cfg Config, deps Dependencies) (*Gateway, error) {
	ipExtractor, err := NewClientIPExtractor(cfg.TrustedProxies)
	if err != nil {
		return nil, err
	}

	authURL, err := parseUpstreamURL("AUTH_SERVICE_URL", cfg.AuthServiceURL)
	if err != nil {
		return nil, err
	}
	policyURL, err := parseUpstreamURL("POLICY_SERVICE_URL", cfg.PolicyServiceURL)
	if err != nil {
		return nil, err
	}
	journalURL, err := parseUpstreamURL("JOURNAL_SERVICE_URL", cfg.JournalServiceURL)
	if err != nil {
		return nil, err
	}
	notificationURL, err := parseUpstreamURL("NOTIFICATION_SERVICE_URL", cfg.NotificationServiceURL)
	if err != nil {
		return nil, err
	}

	authenticator, err := NewAuthenticator(AuthConfig{
		Mode:               cfg.AuthMode,
		DefaultTenantID:    cfg.DefaultTenantID,
		InternalAuthSecret: cfg.InternalAuthSecret,
		AuthClient:         deps.AuthClient,
		Cache:              deps.Cache,
		Limiter:            deps.Limiter,
		AuthMissRateLimit:  cfg.AuthMissRateLimit,
		APIKeyCacheTTL:     cfg.APIKeyCacheTTL,
		MembershipCacheTTL: cfg.MembershipCacheTTL,
	})
	if err != nil {
		return nil, err
	}

	allowlist := NewOriginAllowlist(cfg.CORSAllowedOrigins)
	cookieBridge := NewCookieBridge(allowlist, ipExtractor, cfg.AuthCookieSecure)
	transport := newProxyTransport()

	authTarget := upstreamTarget{
		name:   "auth",
		rawURL: strings.TrimSpace(cfg.AuthServiceURL),
		parsed: authURL,
		proxy:  newReverseProxy("auth", authURL, transport, ipExtractor, cookieBridge, deps.Telemetry, true),
	}
	policyTarget := upstreamTarget{
		name:   "policy",
		rawURL: strings.TrimSpace(cfg.PolicyServiceURL),
		parsed: policyURL,
		proxy:  newReverseProxy("policy", policyURL, transport, ipExtractor, nil, deps.Telemetry, true),
	}
	journalTarget := upstreamTarget{
		name:   "journal",
		rawURL: strings.TrimSpace(cfg.JournalServiceURL),
		parsed: journalURL,
		proxy:  newReverseProxy("journal", journalURL, transport, ipExtractor, nil, deps.Telemetry, true),
	}
	notificationTarget := upstreamTarget{
		name:   "notification",
		rawURL: strings.TrimSpace(cfg.NotificationServiceURL),
		parsed: notificationURL,
		proxy:  newReverseProxy("notification", notificationURL, transport, ipExtractor, nil, deps.Telemetry, true),
	}

	probeTargets := []upstreamTarget{authTarget, policyTarget, journalTarget, notificationTarget}

	var billingRPCProxy http.Handler
	var billingWebhookProxy http.Handler
	if cfg.BillingEnabled && strings.TrimSpace(cfg.BillingServiceURL) != "" {
		billingURL, err := parseUpstreamURL("BILLING_SERVICE_URL", cfg.BillingServiceURL)
		if err != nil {
			return nil, err
		}
		billingTarget := upstreamTarget{
			name:   "billing",
			rawURL: strings.TrimSpace(cfg.BillingServiceURL),
			parsed: billingURL,
			proxy:  newReverseProxy("billing", billingURL, transport, ipExtractor, nil, deps.Telemetry, true),
		}
		billingRPCProxy = billingTarget.proxy
		billingWebhookProxy = newReverseProxy("billing-webhook", billingURL, transport, ipExtractor, nil, deps.Telemetry, false)
		probeTargets = append(probeTargets, billingTarget)
	} else if cfg.BillingEnabled {
		return nil, errors.New("gateway: BILLING_SERVICE_URL is required when BILLING_ENABLED=true")
	}

	readyPinger := newUpstreamPinger(probeTargets)

	rpcRouter := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, authServicePrefix):
			authTarget.proxy.ServeHTTP(w, r)
		case strings.HasPrefix(r.URL.Path, policyServicePrefix):
			policyTarget.proxy.ServeHTTP(w, r)
		case strings.HasPrefix(r.URL.Path, journalServicePrefix), strings.HasPrefix(r.URL.Path, ingestServicePrefix):
			journalTarget.proxy.ServeHTTP(w, r)
		case strings.HasPrefix(r.URL.Path, notificationServicePrefix):
			notificationTarget.proxy.ServeHTTP(w, r)
		case strings.HasPrefix(r.URL.Path, billingServicePrefix):
			if billingRPCProxy == nil {
				writeConnectError(w, http.StatusNotFound, connectCodeNotFound, "billing service is disabled")
				return
			}
			billingRPCProxy.ServeHTTP(w, r)
		default:
			writeConnectError(w, http.StatusNotFound, connectCodeNotFound, "not found")
		}
	})

	maxBodyBytes := cfg.MaxBodyBytes
	if maxBodyBytes <= 0 {
		maxBodyBytes = DefaultMaxBodyBytes
	}

	// Build RPC pipeline from innermost to outermost.
	rpcHandler := bootstrap.ClearStreamWriteDeadline(journalv1connect.RunServiceWatchRunProcedure, rpcRouter)
	rpcHandler = AuthenticatedRateLimit(deps.Limiter, cfg.AuthenticatedRateLimit, rpcHandler)
	rpcHandler = authenticator.Middleware(rpcHandler)
	rpcHandler = cookieBridge.Middleware(rpcHandler)
	rpcHandler = PublicAuthRateLimit(deps.Limiter, cfg.PublicAuthRateLimit, rpcHandler)
	rpcHandler = BodySizeLimit(maxBodyBytes, isStreamingRequest, true, rpcHandler)
	rpcHandler = authenticator.CheckPolicyMiddleware(rpcHandler)
	rpcHandler = canonicalPathGuard(rpcHandler)

	webhookHandler := BodySizeLimit(StripeWebhookMaxBodyBytes, nil, false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if billingWebhookProxy == nil {
			respond.Error(r.Context(), w, http.StatusNotFound, "not found")
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			respond.Error(r.Context(), w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		billingWebhookProxy.ServeHTTP(w, r)
	}))

	readyHandler := handler.Ready(readyPinger)
	metricsHandler := deps.Telemetry.MetricsHandler()

	dispatch := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/livez":
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.Header().Set("Allow", "GET, HEAD")
				respond.Error(r.Context(), w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			handler.Live(w, r)
		case "/readyz":
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.Header().Set("Allow", "GET, HEAD")
				respond.Error(r.Context(), w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			readyHandler.ServeHTTP(w, r)
		case "/metrics":
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.Header().Set("Allow", "GET, HEAD")
				respond.Error(r.Context(), w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			metricsHandler.ServeHTTP(w, r)
		case stripeWebhookPath:
			webhookHandler.ServeHTTP(w, r)
		default:
			if isKnownServicePath(r.URL.Path) {
				if strings.HasPrefix(r.URL.Path, billingServicePrefix) && billingRPCProxy == nil {
					writeConnectError(w, http.StatusNotFound, connectCodeNotFound, "billing service is disabled")
					return
				}
				rpcHandler.ServeHTTP(w, r)
				return
			}
			if !isCanonicalPath(r) {
				writeConnectError(w, http.StatusForbidden, connectCodePermissionDenied, "invalid request path")
				return
			}
			respond.Error(r.Context(), w, http.StatusNotFound, "not found")
		}
	})

	// Preserve repository middleware order (RequestID -> Logger -> Recover) with
	// StripInternalHeaders as the absolute outermost anti-spoofing layer.
	var root http.Handler = dispatch
	root = CORS(allowlist, root)
	root = ClientIPMiddleware(ipExtractor, root)
	root = SecurityHeaders(ipExtractor, root)
	root = middleware.Recover(root)
	root = middleware.Logger(root)
	root = middleware.RequestID(root)
	root = StripInternalHeaders(root)

	return &Gateway{
		handler:     root,
		readyPinger: readyPinger,
	}, nil
}

// ServeHTTP handles incoming gateway HTTP and Connect-Go requests.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.handler.ServeHTTP(w, r)
}

// ReadyPinger returns the readiness pinger probing configured upstream services.
func (g *Gateway) ReadyPinger() handler.Pinger {
	return g.readyPinger
}

func isKnownServicePath(p string) bool {
	return strings.HasPrefix(p, authServicePrefix) ||
		strings.HasPrefix(p, policyServicePrefix) ||
		strings.HasPrefix(p, journalServicePrefix) ||
		strings.HasPrefix(p, ingestServicePrefix) ||
		strings.HasPrefix(p, notificationServicePrefix) ||
		strings.HasPrefix(p, billingServicePrefix)
}

func isStreamingRequest(r *http.Request) bool {
	if r.URL.Path == journalv1connect.RunServiceWatchRunProcedure {
		return true
	}
	contentType := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	return strings.HasPrefix(contentType, "application/connect+")
}

func canonicalPathGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isCanonicalPath(r) {
			writeConnectError(w, http.StatusForbidden, connectCodePermissionDenied, "invalid request path")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func isCanonicalPath(r *http.Request) bool {
	p := r.URL.Path
	if p == "" || !strings.HasPrefix(p, "/") {
		return false
	}
	if strings.Contains(p, "\\") || strings.Contains(p, "//") {
		return false
	}
	if r.URL.RawPath != "" && strings.Contains(r.URL.RawPath, "%") {
		return false
	}
	return path.Clean(p) == p
}

package gateway_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	authv1 "github.com/firstaxel/monitoring/gen/auth/v1"
	"github.com/firstaxel/monitoring/gen/auth/v1/authv1connect"
	billingv1connect "github.com/firstaxel/monitoring/gen/billing/v1/billingv1connect"
	journalv1connect "github.com/firstaxel/monitoring/gen/journal/v1/journalv1connect"
	policyv1connect "github.com/firstaxel/monitoring/gen/policy/v1/policyv1connect"
	"github.com/firstaxel/monitoring/pkg/events"
	"github.com/firstaxel/monitoring/pkg/gateway"
	"github.com/firstaxel/monitoring/pkg/middleware"
	"github.com/firstaxel/monitoring/pkg/ratelimit"
)

const (
	testInternalSecret = "gw-test-internal-secret-0123456789"
	testAllowedOrigin  = "https://app.example.com"
	testOrgID          = "11111111-1111-4111-8111-111111111111"
	testUserID         = "22222222-2222-4222-8222-222222222222"
	testSessionID      = "33333333-3333-4333-8333-333333333333"
)

type mockAuthHandler struct {
	authv1connect.UnimplementedAuthServiceHandler
	calls atomic.Int32
	fn    func(ctx context.Context, req *authv1.AuthenticateBearerRequest) (*authv1.AuthenticateBearerResponse, error)
}

func (m *mockAuthHandler) AuthenticateBearer(
	ctx context.Context,
	req *connect.Request[authv1.AuthenticateBearerRequest],
) (*connect.Response[authv1.AuthenticateBearerResponse], error) {
	m.calls.Add(1)
	resp, err := m.fn(ctx, req.Msg)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

func makeFakeJWT(exp time.Time) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	payload, _ := json.Marshal(map[string]any{"sub": testUserID, "exp": exp.Unix()})
	sig := base64.RawURLEncoding.EncodeToString([]byte("fakesig"))
	return header + "." + base64.RawURLEncoding.EncodeToString(payload) + "." + sig
}

type gwHarness struct {
	gw          *gateway.Gateway
	authHandler *mockAuthHandler
	authSrv     *httptest.Server
	policySrv   *httptest.Server
	journalSrv  *httptest.Server
	notifySrv   *httptest.Server
	billingSrv  *httptest.Server
	cache       *ratelimit.MemoryCache
	limiter     *ratelimit.MemoryLimiter
	chunk1Ack   chan struct{}
	lastHeaders struct {
		mu sync.Mutex
		m  map[string]http.Header
	}
}

func newTestGateway(t *testing.T, customize func(*gateway.Config), authFn func(context.Context, *authv1.AuthenticateBearerRequest) (*authv1.AuthenticateBearerResponse, error)) *gwHarness {
	t.Helper()

	h := &gwHarness{
		cache:     ratelimit.NewMemoryCache(),
		limiter:   ratelimit.NewMemoryLimiter(),
		chunk1Ack: make(chan struct{}),
	}
	h.lastHeaders.m = make(map[string]http.Header)

	recordHeaders := func(name string, hdr http.Header) {
		h.lastHeaders.mu.Lock()
		h.lastHeaders.m[name] = hdr.Clone()
		h.lastHeaders.mu.Unlock()
	}

	h.authHandler = &mockAuthHandler{
		fn: func(ctx context.Context, req *authv1.AuthenticateBearerRequest) (*authv1.AuthenticateBearerResponse, error) {
			if authFn != nil {
				return authFn(ctx, req)
			}
			return nil, connect.NewError(connect.CodeUnauthenticated, nil)
		},
	}

	authMux := http.NewServeMux()
	authPath, authHTTP := authv1connect.NewAuthServiceHandler(h.authHandler)
	authMux.Handle(authPath, authHTTP)
	authMux.HandleFunc("/auth.v1.AuthService/Login", func(w http.ResponseWriter, r *http.Request) {
		recordHeaders("auth_login", r.Header)
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Add("X-Frame-Options", "SAMEORIGIN") // Duplicate upstream security header should be stripped.
		_, _ = w.Write([]byte(`{"tokens":{"accessToken":"acc-1","refreshToken":"ref-secret-1"}}`))
	})
	authMux.HandleFunc("/auth.v1.AuthService/RefreshToken", func(w http.ResponseWriter, r *http.Request) {
		recordHeaders("auth_refresh", r.Header)
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"echo":` + string(bytes.TrimSpace(body)) + `,"tokens":{"accessToken":"acc-2","refreshToken":"ref-secret-2"}}`))
	})
	authMux.HandleFunc("/auth.v1.AuthService/Logout", func(w http.ResponseWriter, r *http.Request) {
		recordHeaders("auth_logout", r.Header)
		_, _ = io.Copy(io.Discard, r.Body)
		if r.Header.Get("X-Test-Force-401") == "1" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"code":"unauthenticated","message":"expired"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	})
	authMux.HandleFunc("/livez", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	h.authSrv = httptest.NewServer(authMux)
	t.Cleanup(h.authSrv.Close)

	h.policySrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recordHeaders("policy", r.Header)
		if r.URL.Path == "/livez" {
			w.WriteHeader(http.StatusOK)
			return
		}
		_, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(h.policySrv.Close)

	h.journalSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recordHeaders("journal", r.Header)
		if r.URL.Path == "/livez" {
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.URL.Path == journalv1connect.RunServiceWatchRunProcedure {
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("Content-Type", "application/connect+json")
			w.WriteHeader(http.StatusOK)
			flusher, ok := w.(http.Flusher)
			_, _ = w.Write([]byte("chunk-one\n"))
			if ok {
				flusher.Flush()
			}
			select {
			case <-h.chunk1Ack:
			case <-r.Context().Done():
				return
			}
			_, _ = w.Write([]byte("chunk-two\n"))
			if ok {
				flusher.Flush()
			}
			return
		}
		body, readErr := io.ReadAll(r.Body)
		if readErr != nil {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			_, _ = w.Write([]byte(`{"code":"invalid_argument","message":"too large"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"bytes":` + string(bytes.TrimSpace(jsonInt(len(body)))) + `}`))
	}))
	t.Cleanup(h.journalSrv.Close)

	h.notifySrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recordHeaders("notify", r.Header)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(h.notifySrv.Close)

	h.billingSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recordHeaders("billing", r.Header)
		if r.URL.Path == "/webhooks/stripe" {
			raw, _ := io.ReadAll(r.Body)
			w.Header().Set("X-Got-Sig", r.Header.Get("Stripe-Signature"))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(raw)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(h.billingSrv.Close)

	cfg := gateway.Config{
		AuthMode:               middleware.AuthModeEnforced,
		InternalAuthSecret:     testInternalSecret,
		AuthServiceURL:         h.authSrv.URL,
		PolicyServiceURL:       h.policySrv.URL,
		JournalServiceURL:      h.journalSrv.URL,
		NotificationServiceURL: h.notifySrv.URL,
		BillingServiceURL:      h.billingSrv.URL,
		BillingEnabled:         true,
		CORSAllowedOrigins:     []string{testAllowedOrigin},
		TrustedProxies:         "10.0.0.1/32",
		PublicAuthRateLimit:    gateway.RateLimitRule{Limit: 100, Window: time.Minute},
		AuthenticatedRateLimit: gateway.RateLimitRule{Limit: 100, Window: time.Minute},
		AuthMissRateLimit:      gateway.RateLimitRule{Limit: 100, Window: time.Minute},
		MaxBodyBytes:           1024,
	}
	if customize != nil {
		customize(&cfg)
	}

	gw, err := gateway.New(cfg, gateway.Dependencies{
		AuthClient: authv1connect.NewAuthServiceClient(http.DefaultClient, h.authSrv.URL),
		Limiter:    h.limiter,
		Cache:      h.cache,
	})
	if err != nil {
		t.Fatalf("gateway.New: %v", err)
	}
	h.gw = gw
	return h
}

func jsonInt(n int) []byte {
	b, _ := json.Marshal(n)
	return b
}

func (h *gwHarness) headersFor(name string) http.Header {
	h.lastHeaders.mu.Lock()
	defer h.lastHeaders.mu.Unlock()
	return h.lastHeaders.m[name].Clone()
}

func TestGatewayStripsSpoofedInternalHeadersAndDeniesInternalRPCs(t *testing.T) {
	h := newTestGateway(t, nil, func(_ context.Context, _ *authv1.AuthenticateBearerRequest) (*authv1.AuthenticateBearerResponse, error) {
		return &authv1.AuthenticateBearerResponse{
			UserId:     testUserID,
			OrgId:      testOrgID,
			Role:       middleware.RoleOwner,
			AuthMethod: middleware.AuthMethodJWT,
		}, nil
	})

	// All 6 internal-only RPCs and unknown paths must be denied (403).
	deniedPaths := []string{
		authv1connect.AuthServiceAuthenticateBearerProcedure,
		authv1connect.AuthServiceCountOrgMembersProcedure,
		policyv1connect.PolicyServiceResolveConnectorSecretProcedure,
		billingv1connect.BillingServiceCheckStartRunProcedure,
		billingv1connect.BillingServiceCheckAddMemberProcedure,
		billingv1connect.BillingServiceGetRetentionDaysProcedure,
		"/auth.v1.AuthService/DoesNotExist",
		"/unknown.v1.Service/Method",
	}
	for _, p := range deniedPaths {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, p, bytes.NewBufferString(`{}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer fake")
		rr := httptest.NewRecorder()
		h.gw.ServeHTTP(rr, req)
		if rr.Code != http.StatusForbidden && rr.Code != http.StatusNotFound {
			t.Errorf("expected internal/unknown path %s denied (403/404), got %d", p, rr.Code)
		}
		if strings.HasPrefix(p, "/auth.v1.") || strings.HasPrefix(p, "/policy.v1.") || strings.HasPrefix(p, "/billing.v1.") {
			if rr.Code != http.StatusForbidden {
				t.Errorf("expected internal RPC %s denied with 403, got %d", p, rr.Code)
			}
		}
	}

	// Spoofed X-Internal-* headers on Login must be stripped before proxying and replaced by gateway-signed service headers.
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, authv1connect.AuthServiceLoginProcedure, bytes.NewBufferString(`{}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Internal-Principal", "spoofed-principal")
	req.Header.Set("X-Internal-Custom", "spoofed-custom")
	rr := httptest.NewRecorder()
	h.gw.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("Login expected 200, got %d body=%s", rr.Code, rr.Body.String())
	}

	proxied := h.headersFor("auth_login")
	if proxied.Get("X-Internal-Custom") != "" {
		t.Errorf("expected spoofed X-Internal-Custom stripped, got %q", proxied.Get("X-Internal-Custom"))
	}
	if proxied.Get(middleware.HeaderInternalPrincipal) != "" {
		t.Errorf("expected spoofed X-Internal-Principal stripped on public Login, got %q", proxied.Get(middleware.HeaderInternalPrincipal))
	}
	if proxied.Get(middleware.HeaderInternalService) != "gateway" || proxied.Get(middleware.HeaderInternalSignature) == "" {
		t.Errorf("expected gateway-signed internal service headers, got %v", proxied)
	}
}

func TestGatewaySecurityHeadersAndCORS(t *testing.T) {
	h := newTestGateway(t, nil, nil)

	// Untrusted peer spoofing X-Forwarded-Proto: https must NOT receive HSTS.
	reqUntrusted := httptest.NewRequestWithContext(t.Context(), http.MethodPost, authv1connect.AuthServiceLoginProcedure, bytes.NewBufferString(`{}`))
	reqUntrusted.RemoteAddr = "203.0.113.99:4444"
	reqUntrusted.Header.Set("Content-Type", "application/json")
	reqUntrusted.Header.Set("X-Forwarded-Proto", "https")
	rrUntrusted := httptest.NewRecorder()
	h.gw.ServeHTTP(rrUntrusted, reqUntrusted)

	for _, hdr := range []string{
		"X-Content-Type-Options",
		"X-Frame-Options",
		"Referrer-Policy",
		"Permissions-Policy",
		"Content-Security-Policy",
	} {
		vals := rrUntrusted.Header().Values(hdr)
		if len(vals) != 1 {
			t.Errorf("expected exactly 1 %s header, got %d: %v", hdr, len(vals), vals)
		}
	}
	if rrUntrusted.Header().Get("Strict-Transport-Security") != "" {
		t.Errorf("untrusted peer must not trigger HSTS, got %q", rrUntrusted.Header().Get("Strict-Transport-Security"))
	}

	// Trusted proxy sending X-Forwarded-Proto: https MUST receive HSTS.
	reqTrusted := httptest.NewRequestWithContext(t.Context(), http.MethodPost, authv1connect.AuthServiceLoginProcedure, bytes.NewBufferString(`{}`))
	reqTrusted.RemoteAddr = "10.0.0.1:4444"
	reqTrusted.Header.Set("Content-Type", "application/json")
	reqTrusted.Header.Set("X-Forwarded-Proto", "https")
	rrTrusted := httptest.NewRecorder()
	h.gw.ServeHTTP(rrTrusted, reqTrusted)
	if rrTrusted.Header().Get("Strict-Transport-Security") == "" {
		t.Error("expected HSTS header for HTTPS request from trusted proxy")
	}

	// CORS allowed origin -> 204 + credentials.
	preflightOK := httptest.NewRequestWithContext(t.Context(), http.MethodOptions, authv1connect.AuthServiceLoginProcedure, nil)
	preflightOK.Header.Set("Origin", testAllowedOrigin)
	preflightOK.Header.Set("Access-Control-Request-Method", http.MethodPost)
	rrOK := httptest.NewRecorder()
	h.gw.ServeHTTP(rrOK, preflightOK)
	if rrOK.Code != http.StatusNoContent ||
		rrOK.Header().Get("Access-Control-Allow-Origin") != testAllowedOrigin ||
		rrOK.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatalf("unexpected allowed CORS preflight: code=%d headers=%v", rrOK.Code, rrOK.Header())
	}

	// CORS disallowed origin -> 403 + no ACAO.
	preflightBad := httptest.NewRequestWithContext(t.Context(), http.MethodOptions, authv1connect.AuthServiceLoginProcedure, nil)
	preflightBad.Header.Set("Origin", "https://evil.example")
	preflightBad.Header.Set("Access-Control-Request-Method", http.MethodPost)
	rrBad := httptest.NewRecorder()
	h.gw.ServeHTTP(rrBad, preflightBad)
	if rrBad.Code != http.StatusForbidden || rrBad.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("unexpected disallowed CORS preflight: code=%d headers=%v", rrBad.Code, rrBad.Header())
	}

	// Wildcard CORS must never pair "*" with Access-Control-Allow-Credentials: true.
	hWild := newTestGateway(t, func(cfg *gateway.Config) {
		cfg.CORSAllowedOrigins = []string{"*"}
	}, nil)
	preflightWild := httptest.NewRequestWithContext(t.Context(), http.MethodOptions, authv1connect.AuthServiceLoginProcedure, nil)
	preflightWild.Header.Set("Origin", "https://any.example")
	preflightWild.Header.Set("Access-Control-Request-Method", http.MethodPost)
	rrWild := httptest.NewRecorder()
	hWild.gw.ServeHTTP(rrWild, preflightWild)
	if rrWild.Code != http.StatusNoContent ||
		rrWild.Header().Get("Access-Control-Allow-Origin") != "*" ||
		rrWild.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("unexpected wildcard CORS preflight: code=%d headers=%v", rrWild.Code, rrWild.Header())
	}
}

func TestGatewayCookieBridgeAndCSRF(t *testing.T) {
	jwt := makeFakeJWT(time.Now().Add(time.Hour))
	h := newTestGateway(t, nil, func(_ context.Context, req *authv1.AuthenticateBearerRequest) (*authv1.AuthenticateBearerResponse, error) {
		if req.GetToken() != jwt {
			return nil, connect.NewError(connect.CodeUnauthenticated, nil)
		}
		return &authv1.AuthenticateBearerResponse{
			UserId:     testUserID,
			SessionId:  testSessionID,
			AuthMethod: middleware.AuthMethodJWT,
		}, nil
	})

	// 1. Browser cookie-mode Login sets HttpOnly au_refresh and strips refreshToken from JSON.
	loginCookieReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, authv1connect.AuthServiceLoginProcedure, bytes.NewBufferString(`{}`))
	loginCookieReq.Header.Set("Content-Type", "application/json")
	loginCookieReq.Header.Set(gateway.HeaderAuthCookieMode, "1")
	loginCookieReq.Header.Set("Origin", testAllowedOrigin)
	rrCookie := httptest.NewRecorder()
	h.gw.ServeHTTP(rrCookie, loginCookieReq)
	if rrCookie.Code != http.StatusOK {
		t.Fatalf("cookie Login expected 200, got %d body=%s", rrCookie.Code, rrCookie.Body.String())
	}
	if strings.Contains(rrCookie.Body.String(), "ref-secret-1") {
		t.Fatalf("cookie Login leaked refreshToken in JSON body: %s", rrCookie.Body.String())
	}
	cookies := rrCookie.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != gateway.RefreshCookieName || !cookies[0].HttpOnly || cookies[0].Value != "ref-secret-1" {
		t.Fatalf("unexpected cookies from cookie Login: %+v", cookies)
	}

	// 2. Non-browser JSON Login preserves refreshToken in JSON and sets no cookie.
	loginJSONReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, authv1connect.AuthServiceLoginProcedure, bytes.NewBufferString(`{}`))
	loginJSONReq.Header.Set("Content-Type", "application/json")
	rrJSON := httptest.NewRecorder()
	h.gw.ServeHTTP(rrJSON, loginJSONReq)
	if !strings.Contains(rrJSON.Body.String(), "ref-secret-1") {
		t.Fatalf("non-browser Login should preserve refreshToken, got: %s", rrJSON.Body.String())
	}
	if len(rrJSON.Result().Cookies()) != 0 {
		t.Fatalf("non-browser Login should not set refresh cookie, got %+v", rrJSON.Result().Cookies())
	}

	// 3. RefreshToken blocks missing or disallowed Origin (CSRF).
	for _, origin := range []string{"", "https://evil.example"} {
		rfBad := httptest.NewRequestWithContext(t.Context(), http.MethodPost, authv1connect.AuthServiceRefreshTokenProcedure, bytes.NewBufferString(`{}`))
		rfBad.Header.Set("Content-Type", "application/json")
		rfBad.AddCookie(&http.Cookie{Name: gateway.RefreshCookieName, Value: "ref-secret-1"})
		if origin != "" {
			rfBad.Header.Set("Origin", origin)
		}
		rrBad := httptest.NewRecorder()
		h.gw.ServeHTTP(rrBad, rfBad)
		if rrBad.Code != http.StatusForbidden {
			t.Errorf("RefreshToken with origin %q expected 403, got %d", origin, rrBad.Code)
		}
	}

	// 4. RefreshToken on allowed Origin injects cookie value into upstream JSON and rotates cookie.
	rfOK := httptest.NewRequestWithContext(t.Context(), http.MethodPost, authv1connect.AuthServiceRefreshTokenProcedure, bytes.NewBufferString(`{}`))
	rfOK.Header.Set("Content-Type", "application/json")
	rfOK.Header.Set("Origin", testAllowedOrigin)
	rfOK.AddCookie(&http.Cookie{Name: gateway.RefreshCookieName, Value: "ref-secret-1"})
	rrRF := httptest.NewRecorder()
	h.gw.ServeHTTP(rrRF, rfOK)
	if rrRF.Code != http.StatusOK {
		t.Fatalf("RefreshToken allowed origin expected 200, got %d body=%s", rrRF.Code, rrRF.Body.String())
	}
	if !strings.Contains(rrRF.Body.String(), `"refreshToken":"ref-secret-1"`) {
		t.Fatalf("expected cookie value injected into upstream RefreshToken request, got: %s", rrRF.Body.String())
	}
	if strings.Contains(rrRF.Body.String(), "ref-secret-2") {
		t.Fatalf("rotated refreshToken leaked in JSON body: %s", rrRF.Body.String())
	}

	// 5. Logout does NOT clear cookie on 401.
	logout401 := httptest.NewRequestWithContext(t.Context(), http.MethodPost, authv1connect.AuthServiceLogoutProcedure, bytes.NewBufferString(`{}`))
	logout401.Header.Set("Content-Type", "application/json")
	logout401.Header.Set("Origin", testAllowedOrigin)
	logout401.Header.Set("Authorization", "Bearer "+jwt)
	logout401.Header.Set("X-Test-Force-401", "1")
	logout401.AddCookie(&http.Cookie{Name: gateway.RefreshCookieName, Value: "ref-secret-2"})
	rr401 := httptest.NewRecorder()
	h.gw.ServeHTTP(rr401, logout401)
	if rr401.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 from Logout, got %d", rr401.Code)
	}
	if len(rr401.Result().Cookies()) != 0 {
		t.Fatalf("Logout must NOT clear au_refresh cookie on 401, got %+v", rr401.Result().Cookies())
	}

	// 6. Logout clears cookie on 200.
	logout200 := httptest.NewRequestWithContext(t.Context(), http.MethodPost, authv1connect.AuthServiceLogoutProcedure, bytes.NewBufferString(`{}`))
	logout200.Header.Set("Content-Type", "application/json")
	logout200.Header.Set("Origin", testAllowedOrigin)
	logout200.Header.Set("Authorization", "Bearer "+jwt)
	logout200.AddCookie(&http.Cookie{Name: gateway.RefreshCookieName, Value: "ref-secret-2"})
	rr200 := httptest.NewRecorder()
	h.gw.ServeHTTP(rr200, logout200)
	if rr200.Code != http.StatusOK {
		t.Fatalf("expected 200 from Logout, got %d", rr200.Code)
	}
	cleared := rr200.Result().Cookies()
	if len(cleared) != 1 || cleared[0].Name != gateway.RefreshCookieName || cleared[0].MaxAge != -1 {
		t.Fatalf("expected au_refresh cleared with MaxAge=-1 on 200 Logout, got %+v", cleared)
	}
}

func TestGatewayRateLimitsBodyLimitWebhooksAndCacheInvalidation(t *testing.T) {
	t.Run("public login, auth miss, and authenticated rate limits", func(t *testing.T) {
		h := newTestGateway(t, func(cfg *gateway.Config) {
			cfg.PublicAuthRateLimit = gateway.RateLimitRule{Limit: 2, Window: time.Minute}
			cfg.AuthMissRateLimit = gateway.RateLimitRule{Limit: 2, Window: time.Minute}
			cfg.AuthenticatedRateLimit = gateway.RateLimitRule{Limit: 2, Window: time.Minute}
		}, func(_ context.Context, req *authv1.AuthenticateBearerRequest) (*authv1.AuthenticateBearerResponse, error) {
			if req.GetToken() == "au_live_valid_key" {
				return &authv1.AuthenticateBearerResponse{
					UserId:     testUserID,
					OrgId:      testOrgID,
					Scopes:     []string{middleware.ScopeRunsRead},
					AuthMethod: middleware.AuthMethodAPIKey,
				}, nil
			}
			return nil, connect.NewError(connect.CodeUnauthenticated, nil)
		})

		// Public Login per-IP limit.
		for i := range 3 {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, authv1connect.AuthServiceLoginProcedure, bytes.NewBufferString(`{}`))
			req.RemoteAddr = "198.51.100.10:1234"
			req.Header.Set("Content-Type", "application/json")
			rr := httptest.NewRecorder()
			h.gw.ServeHTTP(rr, req)
			if i < 2 && rr.Code != http.StatusOK {
				t.Fatalf("login %d expected 200, got %d", i+1, rr.Code)
			}
			if i == 2 && (rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "") {
				t.Fatalf("login 3 expected 429+Retry-After, got code=%d retry=%q", rr.Code, rr.Header().Get("Retry-After"))
			}
		}

		// Per-IP auth-miss limit on unique invalid tokens.
		for i, tok := range []string{"bad-1", "bad-2", "bad-3"} {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, journalv1connect.RunServiceListRunsProcedure, bytes.NewBufferString(`{}`))
			req.RemoteAddr = "198.51.100.20:1234"
			req.Header.Set("Authorization", "Bearer "+tok)
			req.Header.Set(middleware.HeaderOrgID, testOrgID)
			rr := httptest.NewRecorder()
			h.gw.ServeHTTP(rr, req)
			if i < 2 && rr.Code != http.StatusUnauthorized {
				t.Fatalf("invalid token %d expected 401, got %d", i+1, rr.Code)
			}
			if i == 2 && rr.Code != http.StatusTooManyRequests {
				t.Fatalf("invalid token 3 expected 429 auth-miss limit, got %d", rr.Code)
			}
		}

		// Per-principal authenticated limit.
		for i := range 3 {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, journalv1connect.RunServiceListRunsProcedure, bytes.NewBufferString(`{}`))
			req.RemoteAddr = "198.51.100.30:1234"
			req.Header.Set("Authorization", "Bearer au_live_valid_key")
			req.Header.Set(middleware.HeaderOrgID, testOrgID)
			rr := httptest.NewRecorder()
			h.gw.ServeHTTP(rr, req)
			if i < 2 && rr.Code != http.StatusOK {
				t.Fatalf("authed %d expected 200, got %d", i+1, rr.Code)
			}
			if i == 2 && (rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "") {
				t.Fatalf("authed 3 expected 429+Retry-After, got code=%d retry=%q", rr.Code, rr.Header().Get("Retry-After"))
			}
		}
	})

	t.Run("BodySizeLimit enforced even with connect+json content type", func(t *testing.T) {
		h := newTestGateway(t, func(cfg *gateway.Config) {
			cfg.MaxBodyBytes = 64
		}, func(_ context.Context, _ *authv1.AuthenticateBearerRequest) (*authv1.AuthenticateBearerResponse, error) {
			return &authv1.AuthenticateBearerResponse{
				UserId:     testUserID,
				OrgId:      testOrgID,
				Scopes:     []string{middleware.ScopeRunsRead},
				AuthMethod: middleware.AuthMethodAPIKey,
			}, nil
		})

		big := bytes.Repeat([]byte("a"), 128)
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, journalv1connect.RunServiceListRunsProcedure, bytes.NewReader(big))
		req.Header.Set("Content-Type", "application/connect+json")
		req.Header.Set("Authorization", "Bearer au_live_k")
		req.Header.Set(middleware.HeaderOrgID, testOrgID)
		rr := httptest.NewRecorder()
		h.gw.ServeHTTP(rr, req)
		if rr.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("expected 413 for oversized application/connect+json unary RPC, got %d", rr.Code)
		}

		// Chunked/unknown ContentLength still capped by MaxBytesReader.
		chunked := httptest.NewRequestWithContext(t.Context(), http.MethodPost, journalv1connect.RunServiceListRunsProcedure, io.NopCloser(bytes.NewReader(big)))
		chunked.ContentLength = -1
		chunked.Header.Set("Content-Type", "application/connect+json")
		chunked.Header.Set("Authorization", "Bearer au_live_k")
		chunked.Header.Set(middleware.HeaderOrgID, testOrgID)
		rrChunked := httptest.NewRecorder()
		h.gw.ServeHTTP(rrChunked, chunked)
		if rrChunked.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("expected 413 for chunked oversized body, got %d", rrChunked.Code)
		}
	})

	t.Run("stripe webhook disabled returns 404, enabled streams raw body intact", func(t *testing.T) {
		hDisabled := newTestGateway(t, func(cfg *gateway.Config) {
			cfg.BillingEnabled = false
			cfg.BillingServiceURL = ""
		}, nil)
		rr404 := httptest.NewRecorder()
		hDisabled.gw.ServeHTTP(rr404, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhooks/stripe", bytes.NewBufferString(`{}`)))
		if rr404.Code != http.StatusNotFound {
			t.Fatalf("expected 404 when billing disabled, got %d", rr404.Code)
		}

		hEnabled := newTestGateway(t, nil, nil)
		raw := []byte("  { \"id\" : \"evt_raw_whitespace\" }\n")
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhooks/stripe", bytes.NewReader(raw))
		req.Header.Set("Stripe-Signature", "t=123,v1=abc")
		rrOK := httptest.NewRecorder()
		hEnabled.gw.ServeHTTP(rrOK, req)
		if rrOK.Code != http.StatusOK || rrOK.Header().Get("X-Got-Sig") != "t=123,v1=abc" || !bytes.Equal(rrOK.Body.Bytes(), raw) {
			t.Fatalf("stripe webhook raw body/sig mismatch: code=%d sig=%q body=%q", rrOK.Code, rrOK.Header().Get("X-Got-Sig"), rrOK.Body.String())
		}

		rr405 := httptest.NewRecorder()
		hEnabled.gw.ServeHTTP(rr405, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/webhooks/stripe", nil))
		if rr405.Code != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405 for GET /webhooks/stripe, got %d", rr405.Code)
		}
	})

	t.Run("auth cache hit and immediate eviction via SubjectAuthInvalidated", func(t *testing.T) {
		jwt := makeFakeJWT(time.Now().Add(time.Hour))
		h := newTestGateway(t, nil, func(_ context.Context, req *authv1.AuthenticateBearerRequest) (*authv1.AuthenticateBearerResponse, error) {
			if req.GetToken() == "au_live_cached" {
				return &authv1.AuthenticateBearerResponse{
					UserId:     testUserID,
					OrgId:      testOrgID,
					Scopes:     []string{middleware.ScopeRunsRead},
					AuthMethod: middleware.AuthMethodAPIKey,
				}, nil
			}
			return &authv1.AuthenticateBearerResponse{
				UserId:     testUserID,
				OrgId:      testOrgID,
				SessionId:  testSessionID,
				Role:       middleware.RoleAuditor,
				AuthMethod: middleware.AuthMethodJWT,
			}, nil
		})

		bus := events.NewMemoryBus(16)
		if err := ratelimit.SubscribeInvalidations(t.Context(), bus, "gw_inv", h.cache); err != nil {
			t.Fatalf("SubscribeInvalidations: %v", err)
		}

		call := func(token string) {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, journalv1connect.RunServiceListRunsProcedure, bytes.NewBufferString(`{}`))
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set(middleware.HeaderOrgID, testOrgID)
			rr := httptest.NewRecorder()
			h.gw.ServeHTTP(rr, req)
			if rr.Code != http.StatusOK {
				t.Fatalf("expected 200, got %d body=%s", rr.Code, rr.Body.String())
			}
		}

		// API key hit caches result (1 RPC for 2 requests).
		call("au_live_cached")
		call("au_live_cached")
		if got := h.authHandler.calls.Load(); got != 1 {
			t.Fatalf("expected API key cache hit (1 call), got %d", got)
		}

		// JWT hit caches result (2 RPCs total for 2 more requests).
		call(jwt)
		call(jwt)
		if got := h.authHandler.calls.Load(); got != 2 {
			t.Fatalf("expected JWT+membership cache hit (2 calls total), got %d", got)
		}

		// Evict api_key, membership, and session via event bus.
		publishInv := func(ev events.AuthInvalidatedEvent) {
			env, _ := events.NewEnvelope(t.Context(), ev.OrgID)
			ev.Envelope = env
			msg, _ := events.MarshalMessage(t.Context(), events.SubjectAuthInvalidated, env, ev)
			if err := bus.Publish(t.Context(), events.SubjectAuthInvalidated, msg); err != nil {
				t.Fatalf("publish invalidation %s: %v", ev.Kind, err)
			}
		}
		keySum := sha256.Sum256([]byte("au_live_cached"))
		publishInv(events.AuthInvalidatedEvent{Kind: "api_key", Key: hex.EncodeToString(keySum[:])})
		publishInv(events.AuthInvalidatedEvent{Kind: "membership", OrgID: testOrgID, UserID: testUserID})
		publishInv(events.AuthInvalidatedEvent{Kind: "session", Key: testSessionID})
		if err := bus.Close(); err != nil {
			t.Fatalf("bus.Close: %v", err)
		}

		// After eviction, both JWT and API key must re-query AuthService (calls 3 & 4).
		call(jwt)
		call("au_live_cached")
		if got := h.authHandler.calls.Load(); got != 4 {
			t.Fatalf("expected auth cache eviction forcing 4 calls total, got %d", got)
		}
	})
}

func TestGatewayWatchRunStreamsChunksImmediately(t *testing.T) {
	h := newTestGateway(t, nil, func(_ context.Context, _ *authv1.AuthenticateBearerRequest) (*authv1.AuthenticateBearerResponse, error) {
		return &authv1.AuthenticateBearerResponse{
			UserId:     testUserID,
			OrgId:      testOrgID,
			Scopes:     []string{middleware.ScopeRunsRead},
			AuthMethod: middleware.AuthMethodAPIKey,
		}, nil
	})

	gwSrv := httptest.NewServer(h.gw)
	defer gwSrv.Close()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, gwSrv.URL+journalv1connect.RunServiceWatchRunProcedure, bytes.NewBufferString(`{}`))
	if err != nil {
		t.Fatalf("new WatchRun request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer au_live_stream")
	req.Header.Set(middleware.HeaderOrgID, testOrgID)
	req.Header.Set("Content-Type", "application/connect+json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("WatchRun request failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	rd := bufio.NewReader(resp.Body)
	first, err := rd.ReadString('\n')
	if err != nil || first != "chunk-one\n" {
		t.Fatalf("expected chunk-one immediately, got %q err=%v", first, err)
	}
	// Release server only after the client has already received chunk-one, proving
	// zero response buffering (would deadlock if gateway buffered until EOF).
	close(h.chunk1Ack)

	second, err := rd.ReadString('\n')
	if err != nil || second != "chunk-two\n" {
		t.Fatalf("expected chunk-two, got %q err=%v", second, err)
	}
}

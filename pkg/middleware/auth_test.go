package middleware_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/firstaxel/monitoring/pkg/middleware"
	"github.com/firstaxel/monitoring/pkg/ratelimit"
)

type stubAuthenticator struct {
	fn func(ctx context.Context, token, requestedOrgID string) (middleware.Principal, error)
}

func (s stubAuthenticator) AuthenticateBearer(ctx context.Context, token, requestedOrgID string) (middleware.Principal, error) {
	return s.fn(ctx, token, requestedOrgID)
}

type fakeAnyRequest struct {
	connect.AnyRequest
	spec   connect.Spec
	header http.Header
	peer   connect.Peer
}

func (r *fakeAnyRequest) Spec() connect.Spec { return r.spec }
func (r *fakeAnyRequest) Header() http.Header {
	if r.header == nil {
		r.header = make(http.Header)
	}
	return r.header
}
func (r *fakeAnyRequest) Peer() connect.Peer { return r.peer }

func invokeUnary(ctx context.Context, ic connect.Interceptor, procedure string, hdr http.Header, peerAddr string) (middleware.Principal, bool, error) {
	var (
		gotPrincipal middleware.Principal
		hasPrincipal bool
	)
	next := ic.WrapUnary(func(callCtx context.Context, _ connect.AnyRequest) (connect.AnyResponse, error) {
		gotPrincipal, hasPrincipal = middleware.PrincipalFromContext(callCtx)
		return nil, nil
	})
	req := &fakeAnyRequest{
		spec:   connect.Spec{Procedure: procedure},
		header: hdr,
		peer:   connect.Peer{Addr: peerAddr},
	}
	_, err := next(ctx, req)
	return gotPrincipal, hasPrincipal, err
}

func TestAuthInterceptorModesAndRBAC(t *testing.T) {
	ctx := t.Context()

	t.Run("disabled mode injects synthetic OWNER principal", func(t *testing.T) {
		ic := middleware.AuthInterceptor(nil, middleware.AuthModeDisabled, "tenant-local")
		p, ok, err := invokeUnary(ctx, ic, "/policy.v1.PolicyService/UpdatePolicy", http.Header{}, "127.0.0.1:1234")
		if err != nil || !ok {
			t.Fatalf("expected success in disabled mode, ok=%v err=%v", ok, err)
		}
		if p.OrgID != "tenant-local" || p.Role != middleware.RoleOwner || p.AuthMethod != middleware.AuthMethodDisabled {
			t.Fatalf("unexpected disabled principal: %+v", p)
		}
	})

	t.Run("enforced mode allows public RPCs without token", func(t *testing.T) {
		ic := middleware.AuthInterceptor(stubAuthenticator{
			fn: func(context.Context, string, string) (middleware.Principal, error) {
				t.Fatal("authenticator must not be called for public RPC")
				return middleware.Principal{}, nil
			},
		}, middleware.AuthModeEnforced, "")

		if _, _, err := invokeUnary(ctx, ic, "/auth.v1.AuthService/Login", http.Header{}, "1.2.3.4:1234"); err != nil {
			t.Fatalf("expected Login allowed without bearer token, got %v", err)
		}
	})

	t.Run("role hierarchy and deny-by-default", func(t *testing.T) {
		roles := map[string]string{
			"tok-auditor":   middleware.RoleAuditor,
			"tok-developer": middleware.RoleDeveloper,
			"tok-admin":     middleware.RoleAdmin,
			"tok-owner":     middleware.RoleOwner,
		}
		ic := middleware.AuthInterceptor(stubAuthenticator{
			fn: func(_ context.Context, token, requestedOrgID string) (middleware.Principal, error) {
				role, ok := roles[token]
				if !ok {
					return middleware.Principal{}, errors.New("unknown token")
				}
				return middleware.Principal{
					UserID:     "user-1",
					OrgID:      requestedOrgID,
					Role:       role,
					AuthMethod: middleware.AuthMethodJWT,
				}, nil
			},
		}, middleware.AuthModeEnforced, "")

		cases := []struct {
			name      string
			token     string
			procedure string
			wantCode  connect.Code
		}{
			{"auditor can list runs", "tok-auditor", "/journal.v1.RunService/ListRuns", 0},
			{"auditor cannot rollback run", "tok-auditor", "/journal.v1.RunService/RollbackRun", connect.CodePermissionDenied},
			{"developer can rollback run", "tok-developer", "/journal.v1.RunService/RollbackRun", 0},
			{"developer cannot update policy", "tok-developer", "/policy.v1.PolicyService/UpdatePolicy", connect.CodePermissionDenied},
			{"admin can update policy", "tok-admin", "/policy.v1.PolicyService/UpdatePolicy", 0},
			{"owner can update policy", "tok-owner", "/policy.v1.PolicyService/UpdatePolicy", 0},
			{"unlisted RPC denied by default", "tok-owner", "/auth.v1.AuthService/AuthenticateBearer", connect.CodePermissionDenied},
			{"internal-only ResolveConnectorSecret denied", "tok-owner", "/policy.v1.PolicyService/ResolveConnectorSecret", connect.CodePermissionDenied},
			{"user-scoped Logout works", "tok-auditor", "/auth.v1.AuthService/Logout", 0},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				hdr := make(http.Header)
				hdr.Set(middleware.HeaderAuthorization, "Bearer "+tc.token)
				hdr.Set(middleware.HeaderOrgID, "org-1")
				_, _, err := invokeUnary(ctx, ic, tc.procedure, hdr, "1.2.3.4:1234")
				if tc.wantCode == 0 {
					if err != nil {
						t.Fatalf("expected nil error, got %v", err)
					}
					return
				}
				if connect.CodeOf(err) != tc.wantCode {
					t.Fatalf("expected code %s, got %s (err=%v)", tc.wantCode, connect.CodeOf(err), err)
				}
			})
		}
	})

	t.Run("api key scope enforcement", func(t *testing.T) {
		ic := middleware.AuthInterceptor(stubAuthenticator{
			fn: func(_ context.Context, token, _ string) (middleware.Principal, error) {
				switch token {
				case "au_live_reader":
					return middleware.Principal{
						UserID:     "user-1",
						OrgID:      "org-1",
						Scopes:     []string{middleware.ScopeRunsRead},
						AuthMethod: middleware.AuthMethodAPIKey,
					}, nil
				case "au_live_writer":
					return middleware.Principal{
						UserID:     "user-1",
						OrgID:      "org-1",
						Scopes:     []string{middleware.ScopeProxyWrite},
						AuthMethod: middleware.AuthMethodAPIKey,
					}, nil
				default:
					return middleware.Principal{}, errors.New("bad key")
				}
			},
		}, middleware.AuthModeEnforced, "")

		readHdr := make(http.Header)
		readHdr.Set(middleware.HeaderAuthorization, "Bearer au_live_reader")
		if _, _, err := invokeUnary(ctx, ic, "/journal.v1.RunService/ListRuns", readHdr, "1.2.3.4:1"); err != nil {
			t.Fatalf("reader key should list runs, got %v", err)
		}
		if _, _, err := invokeUnary(ctx, ic, "/journal.v1.RunService/RollbackRun", readHdr, "1.2.3.4:1"); connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Fatalf("reader key should be denied RollbackRun, got %v", err)
		}
		if _, _, err := invokeUnary(ctx, ic, "/auth.v1.AuthService/ApproveDeviceAuth", readHdr, "1.2.3.4:1"); connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Fatalf("api key must be denied ApproveDeviceAuth, got %v", err)
		}
		if _, _, err := invokeUnary(ctx, ic, "/auth.v1.AuthService/Logout", readHdr, "1.2.3.4:1"); connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Fatalf("api key must be denied user-scoped Logout, got %v", err)
		}

		writeHdr := make(http.Header)
		writeHdr.Set(middleware.HeaderAuthorization, "Bearer au_live_writer")
		if _, _, err := invokeUnary(ctx, ic, "/ingest.v1.IngestService/StartRun", writeHdr, "1.2.3.4:1"); err != nil {
			t.Fatalf("writer key should call IngestService/StartRun, got %v", err)
		}
	})
}

type recordingLimiter struct {
	keys    []string
	wrapped ratelimit.Limiter
}

func (r *recordingLimiter) Allow(ctx context.Context, key string, limit int, window time.Duration) (bool, time.Duration, error) {
	r.keys = append(r.keys, key)
	return r.wrapped.Allow(ctx, key, limit, window)
}

func TestRateLimitInterceptor(t *testing.T) {
	rec := &recordingLimiter{wrapped: ratelimit.NewMemoryLimiter()}
	ic := middleware.RateLimitInterceptor(
		rec,
		middleware.WithRateLimit(2, time.Minute),
	)

	const plaintextAPIKey = "au_live_plaintext_secret_must_not_appear"
	ctx := middleware.WithPrincipal(t.Context(), middleware.Principal{
		UserID:     "user-1",
		OrgID:      "org-1",
		AuthMethod: middleware.AuthMethodAPIKey,
	})
	hdr := make(http.Header)
	hdr.Set(middleware.HeaderAuthorization, "Bearer "+plaintextAPIKey)

	for i := range 2 {
		if _, _, err := invokeUnary(ctx, ic, "/journal.v1.RunService/ListRuns", hdr, "1.2.3.4:99"); err != nil {
			t.Fatalf("call %d unexpectedly limited: %v", i+1, err)
		}
	}

	_, _, err := invokeUnary(ctx, ic, "/journal.v1.RunService/ListRuns", hdr, "1.2.3.4:99")
	if connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Fatalf("expected CodeResourceExhausted, got %v", err)
	}
	connectErr, ok := errors.AsType[*connect.Error](err)
	if !ok || connectErr.Meta().Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header in connect error meta, got %v", err)
	}

	if len(rec.keys) != 3 {
		t.Fatalf("expected 3 limiter calls, got %d", len(rec.keys))
	}
	for _, key := range rec.keys {
		if strings.Contains(key, plaintextAPIKey) {
			t.Fatalf("limiter key leaked plaintext API key: %q", key)
		}
		if !strings.HasPrefix(key, "api_key:") {
			t.Fatalf("expected hashed api_key: prefix, got %q", key)
		}
	}
}

package middleware_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/firstaxel/monitoring/pkg/middleware"
)

func TestSignAndVerifyInternalHeaders(t *testing.T) {
	const secret = "internal-hmac-secret-test"
	const procedure = "/journal.v1.RunService/ListRuns"
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)

	principal := middleware.Principal{
		UserID:     "user-42",
		OrgID:      "org-7",
		SessionID:  "sess-9",
		Role:       middleware.RoleDeveloper,
		Scopes:     []string{middleware.ScopeRunsRead},
		AuthMethod: middleware.AuthMethodJWT,
		Claims:     map[string]string{"plan": "pro"},
	}

	// Valid SignInternalPrincipal round-trip.
	hdr, err := middleware.SignInternalPrincipal(secret, "gateway", procedure, principal, now)
	if err != nil {
		t.Fatalf("SignInternalPrincipal: %v", err)
	}
	got, hasP, caller, err := middleware.VerifyInternalHeaders(secret, procedure, hdr, now.Add(15*time.Second), 30*time.Second)
	if err != nil || !hasP || caller != "gateway" {
		t.Fatalf("VerifyInternalHeaders: hasP=%v caller=%q err=%v", hasP, caller, err)
	}
	if got.UserID != principal.UserID || got.OrgID != principal.OrgID || got.Role != principal.Role {
		t.Fatalf("principal mismatch: got %+v, want %+v", got, principal)
	}

	// Valid SignInternalService round-trip (no principal).
	svcHdr, err := middleware.SignInternalService(secret, "billing", "/auth.v1.AuthService/CountOrgMembers", now)
	if err != nil {
		t.Fatalf("SignInternalService: %v", err)
	}
	_, hasP, caller, err = middleware.VerifyInternalHeaders(secret, "/auth.v1.AuthService/CountOrgMembers", svcHdr, now, 30*time.Second)
	if err != nil || hasP || caller != "billing" {
		t.Fatalf("VerifyInternalHeaders service-only: hasP=%v caller=%q err=%v", hasP, caller, err)
	}

	// Tampered signature rejected.
	tampered := hdr.Clone()
	sig := tampered.Get(middleware.HeaderInternalSignature)
	tampered.Set(middleware.HeaderInternalSignature, "00"+sig[2:])
	if _, _, _, err := middleware.VerifyInternalHeaders(secret, procedure, tampered, now, 30*time.Second); err == nil {
		t.Fatal("expected tampered signature rejected")
	}

	// Procedure mismatch rejected.
	if _, _, _, err := middleware.VerifyInternalHeaders(secret, "/policy.v1.PolicyService/UpdatePolicy", hdr, now, 30*time.Second); err == nil {
		t.Fatal("expected procedure mismatch rejected")
	}

	// Timestamp >30s skew rejected (past and future).
	if _, _, _, err := middleware.VerifyInternalHeaders(secret, procedure, hdr, now.Add(31*time.Second), 30*time.Second); err == nil {
		t.Fatal("expected stale timestamp >30s rejected")
	}
	if _, _, _, err := middleware.VerifyInternalHeaders(secret, procedure, hdr, now.Add(-31*time.Second), 30*time.Second); err == nil {
		t.Fatal("expected future timestamp >30s rejected")
	}

	// ts <= 0 rejected even if signature matches.
	zeroTSHdr, err := middleware.SignInternalService(secret, "gateway", procedure, time.Unix(0, 0))
	if err != nil {
		t.Fatalf("SignInternalService ts=0: %v", err)
	}
	if _, _, _, err := middleware.VerifyInternalHeaders(secret, procedure, zeroTSHdr, time.Unix(0, 0), 30*time.Second); err == nil {
		t.Fatal("expected ts=0 rejected")
	}
	negTSHdr, err := middleware.SignInternalService(secret, "gateway", procedure, time.Unix(-5, 0))
	if err != nil {
		t.Fatalf("SignInternalService ts=-5: %v", err)
	}
	if _, _, _, err := middleware.VerifyInternalHeaders(secret, procedure, negTSHdr, time.Unix(-5, 0), 30*time.Second); err == nil {
		t.Fatal("expected ts<0 rejected")
	}
}

func TestInternalAuthInterceptorAndClientInterceptor(t *testing.T) {
	const secret = "internal-interceptor-secret"
	now := time.Now().UTC()

	t.Run("empty secret fails closed in AuthModeEnforced", func(t *testing.T) {
		ic := middleware.InternalAuthInterceptor("", middleware.AuthModeEnforced, "")
		_, _, err := invokeUnary(t.Context(), ic, "/journal.v1.RunService/ListRuns", http.Header{}, "127.0.0.1:1")
		if connect.CodeOf(err) != connect.CodeInternal {
			t.Fatalf("expected CodeInternal on empty secret, got %v", err)
		}
	})

	t.Run("WithInternalOnlyProcedures vs WithPublicProcedures vs principal required", func(t *testing.T) {
		ic := middleware.InternalAuthInterceptor(
			secret,
			middleware.AuthModeEnforced,
			"",
			middleware.WithInternalOnlyProcedures("/auth.v1.AuthService/CountOrgMembers"),
			middleware.WithPublicProcedures("/auth.v1.AuthService/Login"),
			middleware.WithInternalAuthClock(func() time.Time { return now }),
		)

		svcOnlyHdr, err := middleware.SignInternalService(secret, "billing", "/auth.v1.AuthService/CountOrgMembers", now)
		if err != nil {
			t.Fatalf("sign internal-only: %v", err)
		}
		if _, _, err := invokeUnary(t.Context(), ic, "/auth.v1.AuthService/CountOrgMembers", svcOnlyHdr, "10.0.0.2:1"); err != nil {
			t.Fatalf("expected internal-only RPC to accept service-only headers, got %v", err)
		}

		pubHdr, err := middleware.SignInternalService(secret, "gateway", "/auth.v1.AuthService/Login", now)
		if err != nil {
			t.Fatalf("sign public: %v", err)
		}
		if _, _, err := invokeUnary(t.Context(), ic, "/auth.v1.AuthService/Login", pubHdr, "10.0.0.2:1"); err != nil {
			t.Fatalf("expected public RPC to accept service-only headers, got %v", err)
		}

		// Non-public, non-internal-only RPC must reject service-only headers (requires principal).
		missingPrincipalHdr, err := middleware.SignInternalService(secret, "gateway", "/journal.v1.RunService/ListRuns", now)
		if err != nil {
			t.Fatalf("sign list runs without principal: %v", err)
		}
		if _, _, err := invokeUnary(t.Context(), ic, "/journal.v1.RunService/ListRuns", missingPrincipalHdr, "10.0.0.2:1"); connect.CodeOf(err) != connect.CodeUnauthenticated {
			t.Fatalf("expected CodeUnauthenticated without principal, got %v", err)
		}
	})

	t.Run("client interceptor signs outbound unary RPC with principal", func(t *testing.T) {
		clientIC := middleware.InternalServiceClientInterceptor(secret, "gateway")
		serverIC := middleware.InternalAuthInterceptor(secret, middleware.AuthModeEnforced, "")

		var (
			gotPrincipal middleware.Principal
			gotCaller    string
		)
		serverNext := serverIC.WrapUnary(func(ctx context.Context, _ connect.AnyRequest) (connect.AnyResponse, error) {
			gotPrincipal, _ = middleware.PrincipalFromContext(ctx)
			gotCaller, _ = middleware.InternalServiceFromContext(ctx)
			return nil, nil
		})
		clientNext := clientIC.WrapUnary(serverNext)

		ctx := middleware.WithPrincipal(t.Context(), middleware.Principal{
			UserID:     "user-99",
			OrgID:      "org-55",
			Role:       middleware.RoleAdmin,
			AuthMethod: middleware.AuthMethodJWT,
		})
		req := &fakeAnyRequest{
			spec:   connect.Spec{Procedure: "/policy.v1.PolicyService/UpdatePolicy"},
			header: make(http.Header),
		}
		if _, err := clientNext(ctx, req); err != nil {
			t.Fatalf("round-trip client->server interceptor failed: %v", err)
		}
		if gotCaller != "gateway" || gotPrincipal.UserID != "user-99" || gotPrincipal.OrgID != "org-55" {
			t.Fatalf("unexpected verified context: caller=%q principal=%+v", gotCaller, gotPrincipal)
		}
	})

	t.Run("WithInternalProcedureCallers enforces per-procedure caller allowlist", func(t *testing.T) {
		const (
			authBearerProc = "/auth.v1.AuthService/AuthenticateBearer"
			retentionProc  = "/billing.v1.BillingService/GetRetentionDays"
			closedProc     = "/policy.v1.PolicyService/ResolveConnectorSecret"
			otherProc      = "/journal.v1.RunService/ListRuns"
		)

		ic := middleware.InternalAuthInterceptor(
			secret,
			middleware.AuthModeEnforced,
			"",
			middleware.WithInternalOnlyProcedures(authBearerProc, retentionProc, closedProc),
			middleware.WithInternalProcedureCallers(map[string][]string{
				authBearerProc: {"gateway"},
				retentionProc:  {"worker", "journal"},
				closedProc:     {},
			}),
			middleware.WithInternalAuthClock(func() time.Time { return now }),
		)

		// Authorized caller succeeds.
		gwHdr, err := middleware.SignInternalService(secret, "gateway", authBearerProc, now)
		if err != nil {
			t.Fatalf("sign gateway: %v", err)
		}
		if _, _, err := invokeUnary(t.Context(), ic, authBearerProc, gwHdr, "10.0.0.2:1"); err != nil {
			t.Fatalf("expected authorized gateway caller to succeed, got %v", err)
		}

		// Both allowed callers succeed for multi-caller allowlist.
		for _, allowed := range []string{"worker", "journal"} {
			hdr, signErr := middleware.SignInternalService(secret, allowed, retentionProc, now)
			if signErr != nil {
				t.Fatalf("sign %s: %v", allowed, signErr)
			}
			if _, _, err := invokeUnary(t.Context(), ic, retentionProc, hdr, "10.0.0.2:1"); err != nil {
				t.Fatalf("expected authorized caller %q to succeed, got %v", allowed, err)
			}
		}

		// Unauthorized caller with valid INTERNAL_AUTH_SECRET gets PermissionDenied.
		unauthHdr, err := middleware.SignInternalService(secret, "billing", authBearerProc, now)
		if err != nil {
			t.Fatalf("sign billing: %v", err)
		}
		if _, _, err := invokeUnary(t.Context(), ic, authBearerProc, unauthHdr, "10.0.0.2:1"); connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Fatalf("expected CodePermissionDenied for unauthorized caller billing, got %v", err)
		}

		// Explicit empty allowlist fails closed.
		closedHdr, err := middleware.SignInternalService(secret, "journal", closedProc, now)
		if err != nil {
			t.Fatalf("sign journal: %v", err)
		}
		if _, _, err := invokeUnary(t.Context(), ic, closedProc, closedHdr, "10.0.0.2:1"); connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Fatalf("expected CodePermissionDenied for empty allowlist, got %v", err)
		}

		// Unlisted procedure still allows any signed internal caller with principal.
		principalHdr, err := middleware.SignInternalPrincipal(secret, "gateway", otherProc, middleware.Principal{
			UserID: "user-1",
			OrgID:  "org-1",
			Role:   middleware.RoleDeveloper,
		}, now)
		if err != nil {
			t.Fatalf("sign otherProc: %v", err)
		}
		if _, _, err := invokeUnary(t.Context(), ic, otherProc, principalHdr, "10.0.0.2:1"); err != nil {
			t.Fatalf("expected unlisted procedure to succeed, got %v", err)
		}
	})
}

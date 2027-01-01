package netutil_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"testing"

	"github.com/firstaxel/monitoring/pkg/netutil"
)

func TestValidateIP(t *testing.T) {
	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"93.184.216.34",
		"2606:4700:4700::1111",
		"2001:4860:4860::8888",
	}
	for _, raw := range allowed {
		t.Run("allow_"+raw, func(t *testing.T) {
			ip := netip.MustParseAddr(raw)
			if err := netutil.ValidateIP(ip); err != nil {
				t.Fatalf("ValidateIP(%s) unexpected error: %v", raw, err)
			}
		})
	}

	blocked := []string{
		"127.0.0.1",
		"::1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254",
		"fe80::1",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"::ffff:10.0.0.5",
		"100.64.0.1",
		"0.0.0.0",
		"::",
		"224.0.0.1",
		"255.255.255.255",
		"192.0.2.1",
		"198.51.100.1",
		"203.0.113.1",
		"fc00::1",
		"fe80::1%eth0",
	}
	for _, raw := range blocked {
		t.Run("block_"+raw, func(t *testing.T) {
			ip := netip.MustParseAddr(raw)
			err := netutil.ValidateIP(ip)
			if !errors.Is(err, netutil.ErrBlockedAddress) {
				t.Fatalf("ValidateIP(%s) expected ErrBlockedAddress, got %v", raw, err)
			}
		})
	}

	t.Run("invalid_zero_addr", func(t *testing.T) {
		if err := netutil.ValidateIP(netip.Addr{}); !errors.Is(err, netutil.ErrBlockedAddress) {
			t.Fatalf("expected ErrBlockedAddress for invalid addr, got %v", err)
		}
	})
}

func TestIsSameOrigin(t *testing.T) {
	mustURL := func(raw string) *url.URL {
		t.Helper()
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("parse %q: %v", raw, err)
		}
		return u
	}

	tests := []struct {
		name string
		a    *url.URL
		b    *url.URL
		want bool
	}{
		{name: "identical", a: mustURL("https://api.example.com/a"), b: mustURL("https://api.example.com/b"), want: true},
		{name: "default https port", a: mustURL("https://api.example.com/a"), b: mustURL("https://API.EXAMPLE.COM:443/b"), want: true},
		{name: "default http port", a: mustURL("http://api.example.com:80/a"), b: mustURL("http://api.example.com/b"), want: true},
		{name: "different port", a: mustURL("https://api.example.com:8443/a"), b: mustURL("https://api.example.com/b"), want: false},
		{name: "different scheme", a: mustURL("https://api.example.com/a"), b: mustURL("http://api.example.com/a"), want: false},
		{name: "different host", a: mustURL("https://a.example.com/x"), b: mustURL("https://b.example.com/x"), want: false},
		{name: "nil url", a: nil, b: mustURL("https://api.example.com"), want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := netutil.IsSameOrigin(tc.a, tc.b); got != tc.want {
				t.Fatalf("IsSameOrigin(%v, %v) = %v, want %v", tc.a, tc.b, got, tc.want)
			}
		})
	}
}

func TestNewSSRFProtectedHTTPClient(t *testing.T) {
	t.Run("blocks loopback when allowPrivate is false", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		client := netutil.NewSSRFProtectedHTTPClient(false)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}

		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			t.Fatal("expected SSRF client to block loopback request")
		}
		if !errors.Is(err, netutil.ErrBlockedAddress) {
			t.Fatalf("expected ErrBlockedAddress, got %v", err)
		}
	})

	t.Run("allows loopback when allowPrivate is true", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		client := netutil.NewSSRFProtectedHTTPClient(true)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}

		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("expected loopback allowed when allowPrivate=true, got %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}
	})

	t.Run("strips sensitive headers on cross-origin redirect and preserves on same-origin", func(t *testing.T) {
		var destHeaders http.Header
		dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			destHeaders = r.Header.Clone()
			w.WriteHeader(http.StatusOK)
		}))
		defer dest.Close()

		var sameOriginHeaders http.Header
		origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/redirect-cross":
				http.Redirect(w, r, dest.URL+"/landing", http.StatusFound)
			case "/redirect-same":
				http.Redirect(w, r, "/same-landing", http.StatusFound)
			case "/same-landing":
				sameOriginHeaders = r.Header.Clone()
				w.WriteHeader(http.StatusOK)
			default:
				http.NotFound(w, r)
			}
		}))
		defer origin.Close()

		client := netutil.NewSSRFProtectedHTTPClient(true)

		sensitive := map[string]string{
			"Authorization": "Bearer top-secret",
			"X-API-Key":     "au_live_secret123",
			"Private-Token": "glpat-secret",
			"Cookie":        "au_refresh=secret-cookie",
		}

		// Cross-origin redirect must strip all sensitive auth headers.
		crossReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, origin.URL+"/redirect-cross", nil)
		if err != nil {
			t.Fatalf("new cross request: %v", err)
		}
		for k, v := range sensitive {
			crossReq.Header.Set(k, v)
		}
		crossReq.Header.Set("X-Non-Sensitive", "keep-me")

		crossResp, err := client.Do(crossReq)
		if err != nil {
			t.Fatalf("cross redirect request failed: %v", err)
		}
		_ = crossResp.Body.Close()

		for k := range sensitive {
			if got := destHeaders.Get(k); got != "" {
				t.Errorf("expected cross-origin redirect to strip %q, got %q", k, got)
			}
		}
		if got := destHeaders.Get("X-Non-Sensitive"); got != "keep-me" {
			t.Errorf("expected non-sensitive header preserved, got %q", got)
		}

		// Same-origin redirect keeps headers intact.
		sameReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, origin.URL+"/redirect-same", nil)
		if err != nil {
			t.Fatalf("new same request: %v", err)
		}
		for k, v := range sensitive {
			sameReq.Header.Set(k, v)
		}

		sameResp, err := client.Do(sameReq)
		if err != nil {
			t.Fatalf("same redirect request failed: %v", err)
		}
		_ = sameResp.Body.Close()

		for k, want := range sensitive {
			if got := sameOriginHeaders.Get(k); got != want {
				t.Errorf("expected same-origin redirect to preserve %q=%q, got %q", k, want, got)
			}
		}
	})

	t.Run("rejects unsupported redirect scheme", func(t *testing.T) {
		origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "file:///etc/passwd")
			w.WriteHeader(http.StatusFound)
		}))
		defer origin.Close()

		client := netutil.NewSSRFProtectedHTTPClient(true)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, origin.URL, nil)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			t.Fatal("expected file:// redirect to be rejected")
		}
	})
}

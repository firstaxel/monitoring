package telemetry

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace/noop"
)

func TestSetupNoopAndNilSafety(t *testing.T) {
	// Nil provider methods must be safe no-ops.
	var nilProv *Provider
	if err := nilProv.Shutdown(t.Context()); err != nil {
		t.Fatalf("nil Shutdown: %v", err)
	}
	nilProv.RecordAction("REVERSIBLE", "EXECUTED", "filesystem")
	nilProv.RecordInterceptDuration("filesystem", "REVERSIBLE", 10*time.Millisecond)
	nilProv.RecordRollback("ROLLED_BACK", "filesystem")
	nilProv.IncActiveStreams()
	nilProv.DecActiveStreams()
	if hdrs := nilProv.InjectHeaders(t.Context()); hdrs != nil {
		t.Fatalf("expected nil headers from nil provider, got %v", hdrs)
	}
	if nilProv.ExtractContext(t.Context(), map[string]string{"traceparent": "00-00-00-01"}) == nil {
		t.Fatal("expected non-nil context from nil ExtractContext")
	}
	if nilProv.ConnectInterceptor() == nil {
		t.Fatal("expected non-nil interceptor from nil provider")
	}

	rrNil := httptest.NewRecorder()
	nilProv.MetricsHandler().ServeHTTP(rrNil, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
	if rrNil.Code != http.StatusNotFound {
		t.Fatalf("expected 404 from nil MetricsHandler, got %d", rrNil.Code)
	}

	// Setup with empty OTLPEndpoint configures a no-op tracer provider.
	prov, err := Setup(t.Context(), Config{ServiceName: "wave2-test"})
	if err != nil {
		t.Fatalf("Setup noop: %v", err)
	}
	if _, ok := prov.tracerProvider.(noop.TracerProvider); !ok {
		t.Fatalf("expected noop.TracerProvider when OTLPEndpoint is empty, got %T", prov.tracerProvider)
	}
	if err := prov.Shutdown(t.Context()); err != nil {
		t.Fatalf("Shutdown first: %v", err)
	}
	if err := prov.Shutdown(t.Context()); err != nil {
		t.Fatalf("Shutdown idempotent second: %v", err)
	}
}

func TestParseOTLPEndpoint(t *testing.T) {
	tests := []struct {
		name         string
		raw          string
		insecureFlag bool
		wantEndpoint string
		wantInsecure bool
		wantErr      bool
	}{
		{
			name:         "schemeless defaults to TLS when OTLPInsecure false",
			raw:          "collector.example.com:4317",
			insecureFlag: false,
			wantEndpoint: "collector.example.com:4317",
			wantInsecure: false,
		},
		{
			name:         "schemeless uses plaintext when OTLPInsecure true",
			raw:          "localhost:4317",
			insecureFlag: true,
			wantEndpoint: "localhost:4317",
			wantInsecure: true,
		},
		{
			name:         "http scheme forces insecure",
			raw:          "http://otel:4317",
			insecureFlag: false,
			wantEndpoint: "otel:4317",
			wantInsecure: true,
		},
		{
			name:         "https scheme requires TLS",
			raw:          "https://otel.example.com:4317",
			insecureFlag: false,
			wantEndpoint: "otel.example.com:4317",
			wantInsecure: false,
		},
		{
			name:         "https scheme rejects OTLPInsecure true",
			raw:          "https://otel.example.com:4317",
			insecureFlag: true,
			wantErr:      true,
		},
		{
			name:         "rejects credentials",
			raw:          "https://user:pass@otel.example.com:4317",
			insecureFlag: false,
			wantErr:      true,
		},
		{
			name:         "rejects path",
			raw:          "https://otel.example.com:4317/v1/traces",
			insecureFlag: false,
			wantErr:      true,
		},
		{
			name:         "rejects query",
			raw:          "otel.example.com:4317?foo=bar",
			insecureFlag: false,
			wantErr:      true,
		},
		{
			name:         "rejects unsupported scheme",
			raw:          "grpc://otel.example.com:4317",
			insecureFlag: false,
			wantErr:      true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ep, insecure, err := parseOTLPEndpoint(tc.raw, tc.insecureFlag)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("parseOTLPEndpoint(%q, %v) expected error, got (%q, %v)", tc.raw, tc.insecureFlag, ep, insecure)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseOTLPEndpoint(%q, %v) unexpected error: %v", tc.raw, tc.insecureFlag, err)
			}
			if ep != tc.wantEndpoint || insecure != tc.wantInsecure {
				t.Fatalf("got (%q, %v), want (%q, %v)", ep, insecure, tc.wantEndpoint, tc.wantInsecure)
			}
		})
	}
}

func TestPrometheusMetricsHandler(t *testing.T) {
	prov, err := Setup(t.Context(), Config{ServiceName: "metrics-test"})
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	defer func() { _ = prov.Shutdown(t.Context()) }()

	prov.RecordAction("REVERSIBLE", "EXECUTED", "filesystem")
	prov.RecordAction("", "", "") // normalized to "unknown"
	prov.RecordInterceptDuration("filesystem", "REVERSIBLE", 42*time.Millisecond)
	prov.RecordInterceptDuration("filesystem", "REVERSIBLE", -5*time.Millisecond) // clamped to 0
	prov.RecordRollback("ROLLED_BACK", "filesystem")
	prov.IncActiveStreams()
	prov.IncActiveStreams()
	prov.DecActiveStreams()

	rr := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil)
	prov.MetricsHandler().ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 from /metrics, got %d", rr.Code)
	}

	body := rr.Body.String()
	for _, want := range []string{
		`agent_undo_actions_total{adapter="filesystem",classification="REVERSIBLE",status="EXECUTED"} 1`,
		`agent_undo_actions_total{adapter="unknown",classification="unknown",status="unknown"} 1`,
		`agent_undo_intercept_duration_seconds_count{adapter="filesystem",classification="REVERSIBLE"} 2`,
		`agent_undo_rollbacks_total{adapter="filesystem",status="ROLLED_BACK"} 1`,
		`agent_undo_active_streams 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics output missing %q", want)
		}
	}
}

func TestInjectAndExtractW3CHeaders(t *testing.T) {
	prov, err := Setup(t.Context(), Config{ServiceName: "trace-prop-test"})
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	defer func() { _ = prov.Shutdown(t.Context()) }()

	sdkTP := trace.NewTracerProvider()
	defer func() { _ = sdkTP.Shutdown(context.Background()) }()
	prov.tracerProvider = sdkTP

	ctx, span := prov.Tracer("test").Start(t.Context(), "parent-op")
	defer span.End()

	headers := prov.InjectHeaders(ctx)
	if headers == nil || headers["traceparent"] == "" {
		t.Fatalf("expected W3C traceparent header, got %v", headers)
	}

	// Verify ExtractContext matches keys case-insensitively without mutating input.
	mixedHeaders := map[string]string{
		"TraceParent": headers["traceparent"],
	}
	extractedCtx := prov.ExtractContext(t.Context(), mixedHeaders)
	if _, ok := mixedHeaders["TraceParent"]; !ok {
		t.Fatal("ExtractContext must not mutate caller headers map")
	}

	_, childSpan := prov.Tracer("test").Start(extractedCtx, "child-op")
	defer childSpan.End()

	if childSpan.SpanContext().TraceID() != span.SpanContext().TraceID() {
		t.Fatalf("trace id mismatch: child=%s parent=%s",
			childSpan.SpanContext().TraceID(),
			span.SpanContext().TraceID(),
		)
	}
}

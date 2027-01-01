// Package telemetry configures OpenTelemetry tracing, Connect-Go RPC
// instrumentation, W3C trace context propagation helpers, and a dedicated
// Prometheus metrics registry.
package telemetry

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	"connectrpc.com/otelconnect"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.45.0"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
)

const (
	defaultServiceName = "agent-undo"
	unknownLabel       = "unknown"

	metricActionsTotal             = "agent_undo_actions_total"
	metricInterceptDurationSeconds = "agent_undo_intercept_duration_seconds"
	metricRollbacksTotal           = "agent_undo_rollbacks_total"
	metricActiveStreams            = "agent_undo_active_streams"
)

var interceptDurationBuckets = []float64{
	0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10,
}

// Config configures OpenTelemetry tracing and Prometheus metrics setup.
type Config struct {
	// ServiceName identifies this binary in exported trace resources.
	// Defaults to "agent-undo" when empty.
	ServiceName string
	// ServiceVersion optionally sets the service.version trace resource attribute.
	ServiceVersion string
	// OTLPEndpoint configures the OTLP gRPC collector address (typically from
	// OTEL_EXPORTER_OTLP_ENDPOINT). Accepts host:port, http://host:port, or
	// https://host:port. When empty, a no-op tracer provider is used with zero
	// outbound connections or exporter goroutines.
	OTLPEndpoint string
	// OTLPInsecure controls plaintext gRPC transport for plain host:port
	// endpoints (defaults to false, requiring TLS). Endpoints with http://
	// always use plaintext; endpoints with https:// always use TLS and fail
	// validation if OTLPInsecure is true.
	OTLPInsecure bool
}

// Provider owns OpenTelemetry tracing, Connect-Go RPC instrumentation, W3C
// trace propagation, and a dedicated Prometheus metrics registry.
type Provider struct {
	tracerProvider trace.TracerProvider
	propagator     propagation.TextMapPropagator
	interceptor    connect.Interceptor
	registry       *prometheus.Registry
	metricsHandler http.Handler

	actionsTotal      *prometheus.CounterVec
	interceptDuration *prometheus.HistogramVec
	rollbacksTotal    *prometheus.CounterVec
	activeStreams     prometheus.Gauge

	shutdownFn   func(context.Context) error
	shutdownOnce sync.Once
	shutdownErr  error
}

// Setup initializes W3C trace propagation, an OpenTelemetry tracer provider,
// a Connect-Go tracing interceptor, and a dedicated Prometheus registry.
//
// When cfg.OTLPEndpoint is empty, Setup configures a no-op tracer provider and
// starts no exporter goroutines or outbound network connections.
func Setup(ctx context.Context, cfg Config) (*Provider, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	serviceName := strings.TrimSpace(cfg.ServiceName)
	if serviceName == "" {
		serviceName = defaultServiceName
	}

	prop := propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	)

	var (
		tp         trace.TracerProvider = noop.NewTracerProvider()
		shutdownFn func(context.Context) error
	)

	if rawEndpoint := strings.TrimSpace(cfg.OTLPEndpoint); rawEndpoint != "" {
		endpoint, insecure, err := parseOTLPEndpoint(rawEndpoint, cfg.OTLPInsecure)
		if err != nil {
			return nil, err
		}

		sdkTP, err := newOTLPTracerProvider(ctx, serviceName, strings.TrimSpace(cfg.ServiceVersion), endpoint, insecure)
		if err != nil {
			return nil, err
		}

		tp = sdkTP
		shutdownFn = sdkTP.Shutdown
	}

	interceptor, err := otelconnect.NewInterceptor(
		otelconnect.WithTracerProvider(tp),
		otelconnect.WithPropagator(prop),
		otelconnect.WithoutMetrics(),
	)
	if err != nil {
		if shutdownFn != nil {
			_ = shutdownFn(ctx)
		}

		return nil, fmt.Errorf("telemetry: create connect interceptor: %w", err)
	}

	registry := prometheus.NewRegistry()
	registry.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)

	actionsTotal := prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: metricActionsTotal,
			Help: "Total number of intercepted agent actions.",
		},
		[]string{"classification", "status", "adapter"},
	)
	interceptDuration := prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    metricInterceptDurationSeconds,
			Help:    "Duration of action interception calls in seconds.",
			Buckets: interceptDurationBuckets,
		},
		[]string{"adapter", "classification"},
	)
	rollbacksTotal := prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: metricRollbacksTotal,
			Help: "Total number of action rollbacks executed.",
		},
		[]string{"status", "adapter"},
	)
	activeStreams := prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: metricActiveStreams,
			Help: "Number of currently active streaming RPCs or event subscriptions.",
		},
	)

	registry.MustRegister(actionsTotal, interceptDuration, rollbacksTotal, activeStreams)

	otel.SetTextMapPropagator(prop)
	otel.SetTracerProvider(tp)

	return &Provider{
		tracerProvider:    tp,
		propagator:        prop,
		interceptor:       interceptor,
		registry:          registry,
		metricsHandler:    promhttp.HandlerFor(registry, promhttp.HandlerOpts{}),
		actionsTotal:      actionsTotal,
		interceptDuration: interceptDuration,
		rollbacksTotal:    rollbacksTotal,
		activeStreams:     activeStreams,
		shutdownFn:        shutdownFn,
	}, nil
}

// Shutdown flushes and shuts down the underlying tracer provider.
// It is nil-safe, idempotent, and a no-op when tracing is disabled.
func (p *Provider) Shutdown(ctx context.Context) error {
	if p == nil {
		return nil
	}

	p.shutdownOnce.Do(func() {
		if p.shutdownFn == nil {
			return
		}

		if ctx == nil {
			ctx = context.Background()
		}

		if err := p.shutdownFn(ctx); err != nil {
			p.shutdownErr = fmt.Errorf("telemetry: shutdown tracer provider: %w", err)
		}
	})

	return p.shutdownErr
}

// ConnectInterceptor returns a Connect-Go interceptor wired with this
// provider's tracer provider and W3C propagator. It is nil-safe and returns a
// pass-through interceptor when called on a nil or uninitialized Provider.
func (p *Provider) ConnectInterceptor() connect.Interceptor {
	if p == nil || p.interceptor == nil {
		return noopInterceptor{}
	}

	return p.interceptor
}

// MetricsHandler returns an HTTP handler exposing this provider's Prometheus
// metrics registry in Prometheus exposition format. It is nil-safe and returns
// http.NotFoundHandler() when called on a nil or uninitialized Provider.
func (p *Provider) MetricsHandler() http.Handler {
	if p == nil || p.metricsHandler == nil {
		return http.NotFoundHandler()
	}

	return p.metricsHandler
}

// Tracer returns a named OpenTelemetry tracer backed by this provider.
// It is nil-safe and returns a no-op tracer when called on a nil or
// uninitialized Provider.
func (p *Provider) Tracer(name string) trace.Tracer {
	if p == nil || p.tracerProvider == nil {
		return noop.NewTracerProvider().Tracer(name)
	}

	return p.tracerProvider.Tracer(name)
}

// RecordAction increments agent_undo_actions_total. Label values should be
// low-cardinality enums; empty or whitespace-only values are recorded as
// "unknown". It is nil-safe.
func (p *Provider) RecordAction(classification, status, adapter string) {
	if p == nil || p.actionsTotal == nil {
		return
	}

	p.actionsTotal.WithLabelValues(
		normalizeLabel(classification),
		normalizeLabel(status),
		normalizeLabel(adapter),
	).Inc()
}

// RecordInterceptDuration observes d on agent_undo_intercept_duration_seconds.
// Negative durations are clamped to zero. Label values should be
// low-cardinality enums; empty or whitespace-only values are recorded as
// "unknown". It is nil-safe.
func (p *Provider) RecordInterceptDuration(adapter, classification string, d time.Duration) {
	if p == nil || p.interceptDuration == nil {
		return
	}

	if d < 0 {
		d = 0
	}

	p.interceptDuration.WithLabelValues(
		normalizeLabel(adapter),
		normalizeLabel(classification),
	).Observe(d.Seconds())
}

// RecordRollback increments agent_undo_rollbacks_total. Label values should be
// low-cardinality enums; empty or whitespace-only values are recorded as
// "unknown". It is nil-safe.
func (p *Provider) RecordRollback(status, adapter string) {
	if p == nil || p.rollbacksTotal == nil {
		return
	}

	p.rollbacksTotal.WithLabelValues(
		normalizeLabel(status),
		normalizeLabel(adapter),
	).Inc()
}

// IncActiveStreams increments agent_undo_active_streams by 1. It is nil-safe.
func (p *Provider) IncActiveStreams() {
	if p == nil || p.activeStreams == nil {
		return
	}

	p.activeStreams.Inc()
}

// DecActiveStreams decrements agent_undo_active_streams by 1. It is nil-safe.
func (p *Provider) DecActiveStreams() {
	if p == nil || p.activeStreams == nil {
		return
	}

	p.activeStreams.Dec()
}

// InjectHeaders serializes W3C trace context and baggage from ctx into a header
// map suitable for asynchronous event envelopes (for example NATS JetStream
// message headers). Returns nil when no propagation headers are produced. It is
// nil-safe.
func (p *Provider) InjectHeaders(ctx context.Context) map[string]string {
	if p == nil || p.propagator == nil || ctx == nil {
		return nil
	}

	carrier := propagation.MapCarrier{}
	p.propagator.Inject(ctx, carrier)
	if len(carrier) == 0 {
		return nil
	}

	return carrier
}

// ExtractContext extracts W3C trace context and baggage from headers into ctx
// without mutating headers. Keys are matched case-insensitively. It is
// nil-safe.
func (p *Provider) ExtractContext(ctx context.Context, headers map[string]string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}

	if p == nil || p.propagator == nil || len(headers) == 0 {
		return ctx
	}

	carrier := make(propagation.MapCarrier, len(headers))
	for k, v := range headers {
		carrier[strings.ToLower(k)] = v
	}

	return p.propagator.Extract(ctx, carrier)
}

func newOTLPTracerProvider(
	ctx context.Context,
	serviceName string,
	serviceVersion string,
	endpoint string,
	insecure bool,
) (*sdktrace.TracerProvider, error) {
	endpointURL := "https://" + endpoint
	if insecure {
		endpointURL = "http://" + endpoint
	}

	exporter, err := otlptracegrpc.New(ctx, otlptracegrpc.WithEndpointURL(endpointURL))
	if err != nil {
		return nil, fmt.Errorf("telemetry: create otlp grpc trace exporter: %w", err)
	}

	attrs := make([]attribute.KeyValue, 0, 2)
	attrs = append(attrs, semconv.ServiceName(serviceName))
	if serviceVersion != "" {
		attrs = append(attrs, semconv.ServiceVersion(serviceVersion))
	}

	res := resource.NewWithAttributes(semconv.SchemaURL, attrs...)

	return sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exporter),
		sdktrace.WithResource(res),
	), nil
}

func parseOTLPEndpoint(raw string, insecureFlag bool) (endpoint string, insecure bool, err error) {
	hasScheme := strings.Contains(raw, "://")
	candidate := raw
	if !hasScheme {
		candidate = "http://" + raw
	}

	u, parseErr := url.Parse(candidate)
	if parseErr != nil {
		return "", false, errors.New("telemetry: invalid otlp endpoint")
	}

	if u.User != nil {
		return "", false, errors.New("telemetry: otlp endpoint must not contain credentials")
	}

	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", false, errors.New("telemetry: otlp endpoint must not contain query or fragment")
	}

	if u.Path != "" && u.Path != "/" {
		return "", false, errors.New("telemetry: otlp grpc endpoint must not include a path")
	}

	if u.Hostname() == "" {
		return "", false, errors.New("telemetry: otlp endpoint host is empty")
	}

	if !hasScheme {
		return u.Host, insecureFlag, nil
	}

	switch strings.ToLower(u.Scheme) {
	case "http":
		return u.Host, true, nil
	case "https":
		if insecureFlag {
			return "", false, errors.New("telemetry: OTLPInsecure cannot be true for an https endpoint")
		}

		return u.Host, false, nil
	default:
		return "", false, fmt.Errorf("telemetry: unsupported otlp endpoint scheme %q", u.Scheme)
	}
}

func normalizeLabel(value string) string {
	if trimmed := strings.TrimSpace(value); trimmed != "" {
		return trimmed
	}

	return unknownLabel
}

type noopInterceptor struct{}

func (noopInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return next
}

func (noopInterceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

func (noopInterceptor) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return next
}

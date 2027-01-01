// Package main is the entry point for the public API gateway binary fronting
// the internal auth, policy, journal, notification, and billing services.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"connectrpc.com/connect"

	"github.com/firstaxel/monitoring/gen/auth/v1/authv1connect"
	"github.com/firstaxel/monitoring/pkg/bootstrap"
	"github.com/firstaxel/monitoring/pkg/env"
	"github.com/firstaxel/monitoring/pkg/gateway"
	"github.com/firstaxel/monitoring/pkg/log"
	"github.com/firstaxel/monitoring/pkg/middleware"
	"github.com/firstaxel/monitoring/pkg/ratelimit"
	"github.com/firstaxel/monitoring/pkg/respond"
	"github.com/firstaxel/monitoring/pkg/telemetry"
)

const (
	serviceName              = "gateway"
	authClientTimeout        = 5 * time.Second
	invalidationConsumerBase = "gateway_auth_invalidations"
	defaultReadHeaderTimeout = 5 * time.Second
	defaultIdleTimeout       = 60 * time.Second
	defaultShutdownTimeout   = 10 * time.Second
)

func main() {
	if err := run(); err != nil {
		slog.Error("fatal error", slog.Any("error", err))
		os.Exit(1)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	context.AfterFunc(ctx, stop)

	cfg, err := env.New[bootstrap.Config]()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	log.Configure(cfg.LogLevel, cfg.LogFormat)
	bootstrap.LogBuildInfo(ctx)

	authMode, err := bootstrap.ValidateAuthMode(cfg)
	if err != nil {
		return err
	}

	tel, err := telemetry.Setup(ctx, telemetry.Config{
		ServiceName:  serviceName,
		OTLPEndpoint: cfg.OTELExporterOTLPEndpoint,
		OTLPInsecure: cfg.OTELExporterOTLPInsecure,
	})
	if err != nil {
		return fmt.Errorf("setup telemetry: %w", err)
	}
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
		defer cancel()
		if shutdownErr := tel.Shutdown(shutdownCtx); shutdownErr != nil {
			slog.WarnContext(shutdownCtx, "failed to shut down telemetry", slog.Any("error", shutdownErr))
		}
	}()

	var (
		limiter      ratelimit.Limiter
		cache        ratelimit.Cache
		usingRedis   bool
		consumerName = invalidationConsumerBase
	)

	if redisURL := strings.TrimSpace(cfg.RedisURL); redisURL != "" {
		redisClient, err := ratelimit.NewRedisClient(ctx, redisURL)
		if err != nil {
			return fmt.Errorf("connect redis: %w", err)
		}
		defer func() {
			shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
			defer cancel()
			if closeErr := redisClient.Close(); closeErr != nil {
				slog.WarnContext(shutdownCtx, "failed to close redis client", slog.Any("error", closeErr))
			}
		}()
		limiter = ratelimit.NewRedisLimiter(redisClient)
		cache = ratelimit.NewRedisCache(redisClient)
		usingRedis = true
		slog.InfoContext(ctx, "connected to Redis rate limiter and auth cache")
	} else {
		slog.WarnContext(ctx, "no REDIS_URL configured; falling back to in-memory rate limiter and auth cache")
		limiter = ratelimit.NewMemoryLimiter()
		cache = ratelimit.NewMemoryCache()
		consumerName = invalidationConsumerBase + "_" + memoryConsumerSuffix()
	}

	bus, err := bootstrap.NewEventBus(ctx, cfg, serviceName)
	if err != nil {
		return err
	}
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
		defer cancel()
		if drainErr := bootstrap.DrainEventBus(shutdownCtx, bus); drainErr != nil {
			slog.WarnContext(shutdownCtx, "failed to close event bus", slog.Any("error", drainErr))
		}
	}()

	if err := ratelimit.SubscribeInvalidations(ctx, bus, consumerName, cache); err != nil {
		return fmt.Errorf("subscribe auth invalidations: %w", err)
	}
	slog.InfoContext(ctx, "subscribed to auth invalidation events",
		slog.String("consumer", consumerName),
		slog.Bool("shared_cache", usingRedis),
	)

	authClient := authv1connect.NewAuthServiceClient(
		bootstrap.NewInternalHTTPClient(authClientTimeout),
		strings.TrimSpace(cfg.AuthServiceURL),
		connect.WithInterceptors(
			tel.ConnectInterceptor(),
			middleware.InternalServiceClientInterceptor(cfg.InternalAuthSecret, serviceName),
		),
	)

	gw, err := gateway.New(gateway.Config{
		AuthMode:               authMode,
		DefaultTenantID:        cfg.DefaultTenantID,
		InternalAuthSecret:     cfg.InternalAuthSecret,
		AuthServiceURL:         cfg.AuthServiceURL,
		PolicyServiceURL:       cfg.PolicyServiceURL,
		JournalServiceURL:      cfg.JournalServiceURL,
		NotificationServiceURL: cfg.NotificationServiceURL,
		BillingServiceURL:      cfg.BillingServiceURL,
		BillingEnabled:         cfg.BillingEnabled,
		CORSAllowedOrigins:     cfg.CORSAllowedOriginsList(),
		TrustedProxies:         cfg.TrustedProxies,
		AuthCookieSecure:       cfg.AuthCookieSecure,
	}, gateway.Dependencies{
		AuthClient: authClient,
		Limiter:    limiter,
		Cache:      cache,
		Telemetry:  tel,
	})
	if err != nil {
		return fmt.Errorf("create gateway: %w", err)
	}

	metricsAddr := strings.TrimSpace(cfg.GatewayMetricsAddr)
	if metricsAddr == "" {
		return bootstrap.RunHTTPServer(ctx, cfg, serviceName, gw)
	}

	serverCtx, cancelServer := context.WithCancel(ctx)
	defer cancelServer()

	metricsServer, metricsListener, err := startMetricsServer(serverCtx, metricsAddr, cfg, tel)
	if err != nil {
		return err
	}

	slog.InfoContext(ctx, "gateway metrics server listening",
		slog.String("service", serviceName),
		slog.String("addr", metricsListener.Addr().String()),
	)

	metricsResult := make(chan error, 1)
	go func() {
		err := metricsServer.Serve(metricsListener)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			cancelServer()
		}
		metricsResult <- err
	}()

	gwErr := bootstrap.RunHTTPServer(serverCtx, cfg, serviceName, gw)
	metricsShutdownErr := shutdownMetricsServer(metricsServer, cfg.ShutdownTimeout)
	metricsServeErr := <-metricsResult
	if errors.Is(metricsServeErr, http.ErrServerClosed) {
		metricsServeErr = nil
	} else if metricsServeErr != nil {
		metricsServeErr = fmt.Errorf("serve gateway metrics: %w", metricsServeErr)
	}

	return errors.Join(gwErr, metricsServeErr, metricsShutdownErr)
}

func startMetricsServer(ctx context.Context, addr string, cfg *bootstrap.Config, tel *telemetry.Provider) (*http.Server, net.Listener, error) {
	readHeaderTimeout := defaultReadHeaderTimeout
	if cfg.ReadTimeout > 0 && cfg.ReadTimeout < readHeaderTimeout {
		readHeaderTimeout = cfg.ReadTimeout
	}

	metricsHandler := tel.MetricsHandler()
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/metrics" {
			respond.Error(r.Context(), w, http.StatusNotFound, "not found")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			respond.Error(r.Context(), w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		metricsHandler.ServeHTTP(w, r)
	})

	server := &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       cfg.ReadTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       defaultIdleTimeout,
	}

	var lc net.ListenConfig
	listener, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("listen gateway metrics server on %q: %w", addr, err)
	}

	return server, listener, nil
}

func shutdownMetricsServer(server *http.Server, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = defaultShutdownTimeout
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	if err := server.Shutdown(ctx); err != nil {
		closeErr := server.Close()
		if closeErr != nil {
			closeErr = fmt.Errorf("close gateway metrics server: %w", closeErr)
		}
		return errors.Join(fmt.Errorf("shutdown gateway metrics server: %w", err), closeErr)
	}

	return nil
}

func memoryConsumerSuffix() string {
	host, err := os.Hostname()
	if err != nil || strings.TrimSpace(host) == "" {
		return strings.ToLower(rand.Text()[:8])
	}
	var b strings.Builder
	for i := range len(host) {
		ch := host[i]
		switch {
		case ch >= 'a' && ch <= 'z', ch >= 'A' && ch <= 'Z', ch >= '0' && ch <= '9', ch == '-', ch == '_':
			b.WriteByte(ch)
		default:
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return strings.ToLower(rand.Text()[:8])
	}
	return b.String()
}

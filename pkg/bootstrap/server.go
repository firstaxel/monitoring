package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/firstaxel/monitoring/pkg/email"
	"github.com/firstaxel/monitoring/pkg/events"
	"github.com/firstaxel/monitoring/pkg/handler"
	"github.com/firstaxel/monitoring/pkg/middleware"
	"github.com/firstaxel/monitoring/pkg/telemetry"
)

const (
	defaultReadHeaderTimeout = 5 * time.Second
	defaultIdleTimeout       = 60 * time.Second
	defaultShutdownTimeout   = 10 * time.Second
	defaultInternalTimeout   = 10 * time.Second
)

// ValidateAuthMode parses cfg.AuthMode and enforces that INTERNAL_AUTH_SECRET
// is non-empty when running in AuthModeEnforced.
func ValidateAuthMode(cfg *Config) (middleware.AuthMode, error) {
	mode, err := middleware.ParseAuthMode(cfg.AuthMode)
	if err != nil {
		return "", err
	}

	if mode == middleware.AuthModeEnforced && strings.TrimSpace(cfg.InternalAuthSecret) == "" {
		return "", errors.New("INTERNAL_AUTH_SECRET is required when AUTH_MODE=enforced")
	}

	return mode, nil
}

// NewEventBus connects to NATS JetStream when cfg.NATSURL is configured, or
// falls back to an in-memory event bus for single-process local development.
func NewEventBus(ctx context.Context, cfg *Config, serviceName string) (events.Bus, error) {
	if natsURL := strings.TrimSpace(cfg.NATSURL); natsURL != "" {
		bus, err := events.NewNATSBus(ctx, natsURL, events.WithConnectionName(serviceName))
		if err != nil {
			return nil, fmt.Errorf("connect nats event bus: %w", err)
		}

		slog.InfoContext(ctx, "connected to NATS JetStream event bus",
			slog.String("service", serviceName),
		)

		return bus, nil
	}

	slog.WarnContext(ctx, "no NATS_URL configured; falling back to in-memory event bus",
		slog.String("service", serviceName),
	)

	return events.NewMemoryBus(events.DefaultMemoryBufferSize), nil
}

// DrainEventBus closes bus within ctx's deadline.
func DrainEventBus(ctx context.Context, bus events.Bus) error {
	if bus == nil {
		return nil
	}

	done := make(chan error, 1)
	go func() {
		done <- bus.Close()
	}()

	select {
	case err := <-done:
		if err != nil {
			return fmt.Errorf("close event bus: %w", err)
		}

		return nil
	case <-ctx.Done():
		return fmt.Errorf("drain event bus: %w", ctx.Err())
	}
}

// NewEmailSender builds the configured outbound email sender (SMTP, Resend, or
// nil when explicitly disabled).
func NewEmailSender(cfg *Config) (email.Sender, error) {
	from := strings.TrimSpace(cfg.EmailFrom)
	if from == "" {
		from = strings.TrimSpace(cfg.SMTPFrom)
	}

	switch provider := strings.ToLower(strings.TrimSpace(cfg.EmailProvider)); provider {
	case "", "smtp":
		sender, err := email.NewSMTPSender(email.SMTPConfig{
			Host:              cfg.SMTPHost,
			Port:              cfg.SMTPPort,
			Username:          cfg.SMTPUser,
			Password:          cfg.SMTPPass,
			From:              from,
			UseTLS:            cfg.SMTPUseTLS,
			RequireTLS:        cfg.SMTPRequireTLS,
			AllowInsecureAuth: cfg.SMTPAllowInsecureAuth,
		})
		if err != nil {
			return nil, fmt.Errorf("configure smtp email sender: %w", err)
		}

		return sender, nil

	case "resend":
		sender, err := email.NewResendSender(email.ResendConfig{
			APIKey: cfg.ResendAPIKey,
			From:   from,
		})
		if err != nil {
			return nil, fmt.Errorf("configure resend email sender: %w", err)
		}

		return sender, nil

	case "none", "disabled":
		return nil, nil

	default:
		return nil, fmt.Errorf("unsupported EMAIL_PROVIDER %q", cfg.EmailProvider)
	}
}

// NewInternalHTTPClient returns an HTTP client configured with a bounded
// timeout for internal Connect-Go service-to-service RPC calls.
func NewInternalHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = defaultInternalTimeout
	}

	return &http.Client{Timeout: timeout}
}

// NewServiceRouter creates a chi router preserving the repository middleware
// order (RequestID -> Logger -> Recover) and mounts /livez, /readyz, and
// /metrics.
func NewServiceRouter(tel *telemetry.Provider, pingers ...handler.Pinger) chi.Router {
	router := chi.NewRouter()
	router.Use(middleware.RequestID)
	router.Use(middleware.Logger)
	router.Use(middleware.Recover)

	router.Get("/livez", handler.Live)
	router.Get("/readyz", handler.Ready(pingers...))
	router.Handle("/metrics", tel.MetricsHandler())

	return router
}

// ClearStreamWriteDeadline clears the server's HTTP WriteTimeout on a
// long-lived server-streaming RPC path so streams stay open until completion
// or client disconnect.
func ClearStreamWriteDeadline(streamPath string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == streamPath {
			rc := http.NewResponseController(w)
			if err := rc.SetWriteDeadline(time.Time{}); err != nil && !errors.Is(err, http.ErrNotSupported) {
				slog.WarnContext(r.Context(), "failed to clear write deadline for streaming rpc",
					slog.String("path", r.URL.Path),
					slog.Any("error", err),
				)
			}
		}

		next.ServeHTTP(w, r)
	})
}

// RunHTTPServer serves h over HTTP/1.1 and cleartext HTTP/2 (h2c) until ctx
// is canceled or serving fails, then shuts down gracefully within
// cfg.ShutdownTimeout.
func RunHTTPServer(ctx context.Context, cfg *Config, serviceName string, h http.Handler) error {
	readHeaderTimeout := defaultReadHeaderTimeout
	if cfg.ReadTimeout > 0 && cfg.ReadTimeout < readHeaderTimeout {
		readHeaderTimeout = cfg.ReadTimeout
	}

	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)

	server := &http.Server{
		Addr:              net.JoinHostPort("", cfg.Port),
		Handler:           h,
		Protocols:         protocols,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       cfg.ReadTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       defaultIdleTimeout,
	}

	var listenConfig net.ListenConfig

	listener, err := listenConfig.Listen(ctx, "tcp", server.Addr)
	if err != nil {
		return fmt.Errorf("listen %s server: %w", serviceName, err)
	}

	slog.InfoContext(ctx, "service listening",
		slog.String("service", serviceName),
		slog.String("addr", listener.Addr().String()),
	)

	serveResult := make(chan error, 1)
	go func() {
		serveResult <- server.Serve(listener)
	}()

	var serveErr error
	serveFinished := false

	select {
	case err := <-serveResult:
		serveErr = normalizeServerError(serviceName, err)
		serveFinished = true
	case <-ctx.Done():
		slog.InfoContext(ctx, "shutting down service",
			slog.String("service", serviceName),
			slog.Any("cause", context.Cause(ctx)),
		)
	}

	shutdownErr := shutdownHTTPServer(serviceName, server, cfg.ShutdownTimeout)
	if !serveFinished {
		serveErr = normalizeServerError(serviceName, <-serveResult)
	}

	return errors.Join(serveErr, shutdownErr)
}

func shutdownHTTPServer(serviceName string, server *http.Server, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = defaultShutdownTimeout
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	if err := server.Shutdown(ctx); err != nil {
		closeErr := server.Close()
		if closeErr != nil {
			closeErr = fmt.Errorf("close %s server: %w", serviceName, closeErr)
		}

		return errors.Join(fmt.Errorf("shutdown %s server: %w", serviceName, err), closeErr)
	}

	return nil
}

func normalizeServerError(serviceName string, err error) error {
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}

	return fmt.Errorf("serve %s: %w", serviceName, err)
}

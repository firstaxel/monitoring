// Package main is the entry point for the HTTP/Connect-Go monitoring API server.
package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/firstaxel/monitoring/gen/journal/v1/journalv1connect"
	"github.com/firstaxel/monitoring/gen/policy/v1/policyv1connect"
	"github.com/firstaxel/monitoring/pkg/bootstrap"
	journaldb "github.com/firstaxel/monitoring/pkg/db/journal"
	"github.com/firstaxel/monitoring/pkg/db/migrate"
	policydb "github.com/firstaxel/monitoring/pkg/db/policy"
	"github.com/firstaxel/monitoring/pkg/env"
	"github.com/firstaxel/monitoring/pkg/handler"
	"github.com/firstaxel/monitoring/pkg/log"
	"github.com/firstaxel/monitoring/pkg/middleware"
	"github.com/firstaxel/monitoring/pkg/service"
)

const (
	// defaultReadHeaderTimeout caps how long the server waits for request
	// headers, limiting slow-header attacks.
	defaultReadHeaderTimeout = 5 * time.Second

	// defaultIdleTimeout caps how long an idle keep-alive connection stays open.
	defaultIdleTimeout = 60 * time.Second
)

// app holds the dependencies shared by the HTTP/Connect-Go server.
type app struct {
	config     *bootstrap.Config
	policyDB   *policydb.DB
	journalDB  *journaldb.DB
	policySvc  *service.PolicyService
	journalSvc *service.JournalService
}

func main() {
	if err := run(); err != nil {
		slog.Error("fatal error", slog.Any("error", err))
		os.Exit(1)
	}
}

// run starts the HTTP/Connect-Go server with signal-aware cancellation.
// A second signal during shutdown terminates the process immediately.
func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Once shutdown begins, a second signal terminates the process.
	context.AfterFunc(ctx, stop)

	config, err := env.New[bootstrap.Config]()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	log.Configure(config.LogLevel, config.LogFormat)
	bootstrap.LogBuildInfo(ctx)

	if config.AutoMigrate {
		if err := autoMigrate(ctx, config); err != nil {
			return err
		}
	}

	policyDB, journalDB, err := bootstrap.ConnectDualDBs(ctx, config)
	if err != nil {
		return err
	}
	defer policyDB.Close()
	defer journalDB.Close()

	startupEngine, err := bootstrap.LoadStartupPolicy(config.PolicyFile)
	if err != nil {
		return err
	}

	registry, closeAdapters, err := bootstrap.NewAdapterRegistry(ctx, startupEngine.Config(), config.TargetDatabaseURL)
	if err != nil {
		return err
	}
	defer closeAdapters()

	policySvc := service.NewPolicyService(policyDB, startupEngine, registry)
	journalSvc := service.NewJournalService(journalDB, policySvc, registry)

	a := &app{
		config:     config,
		policyDB:   policyDB,
		journalDB:  journalDB,
		policySvc:  policySvc,
		journalSvc: journalSvc,
	}

	return a.serve(ctx)
}

func autoMigrate(ctx context.Context, config *bootstrap.Config) error {
	targets := []struct {
		name       string
		urlFn      func() (string, error)
		migrations fs.FS
	}{
		{name: "policy", urlFn: config.PolicyDatabaseURL, migrations: policydb.Migrations},
		{name: "journal", urlFn: config.JournalDatabaseURL, migrations: journaldb.Migrations},
	}

	for _, target := range targets {
		url, err := target.urlFn()
		if err != nil {
			return fmt.Errorf("resolve %s database url: %w", target.name, err)
		}

		if err := migrate.UpPostgres(ctx, url, target.migrations, "migrations"); err != nil {
			return fmt.Errorf("migrate %s database: %w", target.name, err)
		}
	}

	return nil
}

// serve runs the HTTP/Connect-Go server (with h2c for HTTP/2 gRPC + HTTP/1.1
// Connect-Web) until ctx is canceled, then shuts it down within the configured
// timeout. A listener or shutdown failure is returned even when it happens
// during cancellation.
func (a *app) serve(ctx context.Context) error {
	readHeaderTimeout := defaultReadHeaderTimeout
	if a.config.ReadTimeout > 0 && a.config.ReadTimeout < readHeaderTimeout {
		readHeaderTimeout = a.config.ReadTimeout
	}

	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)

	server := &http.Server{
		Addr:              net.JoinHostPort("", a.config.Port),
		Handler:           a.routes(),
		Protocols:         protocols,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       a.config.ReadTimeout,
		WriteTimeout:      a.config.WriteTimeout,
		IdleTimeout:       defaultIdleTimeout,
	}

	var listenConfig net.ListenConfig

	listener, err := listenConfig.Listen(ctx, "tcp", server.Addr)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}

	slog.InfoContext(ctx, "server listening", slog.String("addr", listener.Addr().String()))

	serveResult := make(chan error, 1)

	go func() {
		serveResult <- server.Serve(listener)
	}()

	var serveErr error
	serveFinished := false

	select {
	case err := <-serveResult:
		serveErr = serverError(err)
		serveFinished = true
	case <-ctx.Done():
		slog.InfoContext(ctx, "shutting down server", slog.Any("cause", context.Cause(ctx)))
	}

	shutdownErr := shutdownServer(server, a.config.ShutdownTimeout)

	if !serveFinished {
		serveErr = serverError(<-serveResult)
	}

	return errors.Join(serveErr, shutdownErr)
}

// routes builds the HTTP handler tree. Middleware order matters: the
// request ID is assigned first so the logger and panic recovery can use it,
// recovery runs inside the logger so recovered panics are logged as 500s,
// and CORS runs inside recovery so preflight responses are logged and tracked.
func (a *app) routes() http.Handler {
	router := chi.NewRouter()
	router.Use(middleware.RequestID)
	router.Use(middleware.Logger)
	router.Use(middleware.Recover)
	router.Use(handler.CORS(a.config.CORSAllowedOriginsList()))

	router.Get("/livez", handler.Live)
	router.Get("/readyz", handler.Ready(a.policyDB, a.journalDB))

	policyPath, policyHTTPHandler := policyv1connect.NewPolicyServiceHandler(
		handler.NewPolicyHandler(a.policySvc, a.config.DefaultTenantID),
	)
	router.Mount(policyPath, policyHTTPHandler)

	journalPath, journalHTTPHandler := journalv1connect.NewRunServiceHandler(
		handler.NewJournalHandler(a.journalSvc, a.config.DefaultTenantID),
	)
	router.Mount(journalPath, clearStreamWriteDeadline(journalHTTPHandler))

	return router
}

// clearStreamWriteDeadline clears the server's HTTP WriteTimeout on long-lived
// server-streaming RPCs so streams remain open until completion or client disconnect.
func clearStreamWriteDeadline(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == journalv1connect.RunServiceWatchRunProcedure {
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

// shutdownServer stops the server gracefully, forcing open connections
// closed when the timeout expires first. It uses a fresh context because
// the process context is already canceled.
func shutdownServer(server *http.Server, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	if err := server.Shutdown(ctx); err != nil {
		closeErr := server.Close()
		if closeErr != nil {
			closeErr = fmt.Errorf("close server: %w", closeErr)
		}

		return errors.Join(fmt.Errorf("shutdown server: %w", err), closeErr)
	}

	return nil
}

// serverError converts the result of Serve into an error, treating the
// expected result of a shutdown as success.
func serverError(err error) error {
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}

	return fmt.Errorf("serve: %w", err)
}

// Package main is the entry point for the monitoring application.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/firstaxel/monitoring/pkg/db"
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

// Config holds the environment configuration for this process.
type Config struct {
	LogLevel        slog.Level    `env:"LOG_LEVEL,default=info"`
	LogFormat       log.Format    `env:"LOG_FORMAT,default=auto"`
	DatabaseURL     string        `env:"DATABASE_URL,required"`
	Port            string        `env:"PORT,default=8080"`
	ReadTimeout     time.Duration `env:"READ_TIMEOUT,default=10s"`
	WriteTimeout    time.Duration `env:"WRITE_TIMEOUT,default=10s"`
	ShutdownTimeout time.Duration `env:"SHUTDOWN_TIMEOUT,default=10s"`
}

// app holds the dependencies shared by the process's workloads.
type app struct {
	config   *Config
	database *db.DB
}

func main() {
	if err := run(); err != nil {
		slog.Error("fatal error", slog.Any("error", err))
		os.Exit(1)
	}
}

// run loads configuration, opens shared dependencies, and runs the HTTP
// server until it fails or the process receives an interrupt or termination
// signal. A second signal during shutdown terminates the process immediately.
func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Once shutdown begins, a second signal terminates the process.
	context.AfterFunc(ctx, stop)

	config, err := env.New[Config]()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	log.Configure(config.LogLevel, config.LogFormat)
	logBuildInfo(ctx)

	app := &app{
		config: config,
	}

	database, err := db.New(ctx, config.DatabaseURL)
	if err != nil {
		return fmt.Errorf("connect database: %w", err)
	}
	defer database.Close()

	app.database = database

	return app.serve(ctx)
}

// logBuildInfo logs embedded toolchain and VCS metadata at debug level.
func logBuildInfo(ctx context.Context) {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return
	}

	attrs := []slog.Attr{
		slog.String("go_version", info.GoVersion),
	}

	for _, setting := range info.Settings {
		switch setting.Key {
		case "vcs.revision":
			attrs = append(attrs, slog.String("revision", setting.Value))
		case "vcs.modified":
			attrs = append(attrs, slog.String("modified", setting.Value))
		}
	}

	slog.LogAttrs(ctx, slog.LevelDebug, "build info", attrs...)
}

// serve runs the HTTP server until ctx is canceled, then shuts it down
// within the configured timeout. A listener or shutdown failure is returned
// even when it happens during cancellation.
func (a *app) serve(ctx context.Context) error {
	readHeaderTimeout := defaultReadHeaderTimeout
	if a.config.ReadTimeout > 0 && a.config.ReadTimeout < readHeaderTimeout {
		readHeaderTimeout = a.config.ReadTimeout
	}

	server := &http.Server{
		Addr:              net.JoinHostPort("", a.config.Port),
		Handler:           a.routes(),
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
// and recovery runs inside the logger so recovered panics are logged as 500s.
func (a *app) routes() http.Handler {
	router := chi.NewRouter()
	router.Use(middleware.RequestID)
	router.Use(middleware.Logger)
	router.Use(middleware.Recover)

	router.Get("/livez", handler.Live)
	router.Get("/readyz", handler.Ready(a.database))

	example := handler.New(service.New(a.database))

	router.Route("/api", func(r chi.Router) {
		r.Get("/example", example.GetExample)
	})

	return router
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

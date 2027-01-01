// Package main is the entry point for the policy domain service binary backed
// exclusively by policy_db.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"connectrpc.com/connect"

	"github.com/firstaxel/monitoring/gen/policy/v1/policyv1connect"
	"github.com/firstaxel/monitoring/pkg/bootstrap"
	"github.com/firstaxel/monitoring/pkg/db/migrate"
	policydb "github.com/firstaxel/monitoring/pkg/db/policy"
	"github.com/firstaxel/monitoring/pkg/env"
	"github.com/firstaxel/monitoring/pkg/handler"
	"github.com/firstaxel/monitoring/pkg/log"
	"github.com/firstaxel/monitoring/pkg/middleware"
	"github.com/firstaxel/monitoring/pkg/secretbox"
	"github.com/firstaxel/monitoring/pkg/service"
	"github.com/firstaxel/monitoring/pkg/telemetry"
)

const serviceName = "policy"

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

	policyURL, err := cfg.PolicyDatabaseURL()
	if err != nil {
		return err
	}

	if cfg.AutoMigrate {
		if err := migrate.UpPostgres(ctx, policyURL, policydb.Migrations, "migrations"); err != nil {
			return fmt.Errorf("migrate policy database: %w", err)
		}
	}

	policyDB, err := policydb.New(ctx, policyURL)
	if err != nil {
		return fmt.Errorf("connect policy database: %w", err)
	}
	defer policyDB.Close()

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

	startupEngine, err := bootstrap.LoadStartupPolicy(cfg.PolicyFile)
	if err != nil {
		return err
	}

	// Empty targetDatabaseURL ensures cmd/policy never opens a second DB pool;
	// the registry is used strictly for TestPolicy adapter matching.
	registry, closeAdapters, err := bootstrap.NewAdapterRegistry(ctx, startupEngine.Config(), "")
	if err != nil {
		return err
	}
	defer closeAdapters()

	opts := []service.PolicyOption{
		service.WithPolicyEventBus(bus),
	}
	if strings.TrimSpace(cfg.EncryptionKey) != "" {
		encKey, err := secretbox.ParseKey(cfg.EncryptionKey)
		if err != nil {
			return fmt.Errorf("parse ENCRYPTION_KEY: %w", err)
		}
		opts = append(opts, service.WithEncryptionKey(encKey))
	} else {
		slog.WarnContext(ctx, "ENCRYPTION_KEY is unset; connector secret encryption and resolution are unavailable")
	}

	policySvc := service.NewPolicyService(policyDB, startupEngine, registry, opts...)

	internalAuth := middleware.InternalAuthInterceptor(
		cfg.InternalAuthSecret,
		authMode,
		cfg.DefaultTenantID,
		middleware.WithInternalOnlyProcedures(
			policyv1connect.PolicyServiceResolveConnectorSecretProcedure,
		),
		middleware.WithInternalProcedureCallers(map[string][]string{
			policyv1connect.PolicyServiceResolveConnectorSecretProcedure: {"journal"},
		}),
	)

	router := bootstrap.NewServiceRouter(tel, policyDB)
	policyPath, policyHTTPHandler := policyv1connect.NewPolicyServiceHandler(
		handler.NewPolicyHandler(policySvc, cfg.DefaultTenantID),
		connect.WithInterceptors(tel.ConnectInterceptor(), internalAuth),
	)
	router.Mount(policyPath, policyHTTPHandler)

	return bootstrap.RunHTTPServer(ctx, cfg, serviceName, router)
}

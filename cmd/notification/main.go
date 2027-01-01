// Package main is the entry point for the notification domain service binary
// backed exclusively by notification_db.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"connectrpc.com/connect"

	"github.com/firstaxel/monitoring/gen/notification/v1/notificationv1connect"
	"github.com/firstaxel/monitoring/pkg/bootstrap"
	"github.com/firstaxel/monitoring/pkg/db/migrate"
	notificationdb "github.com/firstaxel/monitoring/pkg/db/notification"
	"github.com/firstaxel/monitoring/pkg/env"
	"github.com/firstaxel/monitoring/pkg/handler"
	"github.com/firstaxel/monitoring/pkg/log"
	"github.com/firstaxel/monitoring/pkg/middleware"
	"github.com/firstaxel/monitoring/pkg/notify"
	"github.com/firstaxel/monitoring/pkg/secretbox"
	"github.com/firstaxel/monitoring/pkg/service"
	"github.com/firstaxel/monitoring/pkg/telemetry"
)

const serviceName = "notification"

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

	encKey, err := secretbox.ParseKey(cfg.EncryptionKey)
	if err != nil {
		return fmt.Errorf("parse ENCRYPTION_KEY: %w", err)
	}

	notifURL, err := cfg.NotificationDatabaseURL()
	if err != nil {
		return err
	}

	if cfg.AutoMigrate {
		if err := migrate.UpPostgres(ctx, notifURL, notificationdb.Migrations, "migrations"); err != nil {
			return fmt.Errorf("migrate notification database: %w", err)
		}
	}

	notificationDB, err := notificationdb.New(ctx, notifURL)
	if err != nil {
		return fmt.Errorf("connect notification database: %w", err)
	}
	defer notificationDB.Close()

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

	emailSender, err := bootstrap.NewEmailSender(cfg)
	if err != nil {
		return err
	}

	dispatcher := notify.NewDispatcher(notify.WithAllowPrivate(cfg.AllowPrivateWebhooks))

	opts := []service.NotificationOption{
		service.WithNotificationBus(bus),
		service.WithNotificationDispatcher(dispatcher),
		service.WithNotificationAllowPrivate(cfg.AllowPrivateWebhooks),
	}
	if emailSender != nil {
		opts = append(opts, service.WithNotificationEmailSender(emailSender))
	}

	notificationSvc, err := service.NewNotificationService(notificationDB, encKey, opts...)
	if err != nil {
		return fmt.Errorf("create notification service: %w", err)
	}

	internalAuth := middleware.InternalAuthInterceptor(cfg.InternalAuthSecret, authMode, cfg.DefaultTenantID)

	router := bootstrap.NewServiceRouter(tel, notificationDB)
	notifPath, notifHTTPHandler := notificationv1connect.NewNotificationServiceHandler(
		handler.NewNotificationHandler(notificationSvc),
		connect.WithInterceptors(tel.ConnectInterceptor(), internalAuth),
	)
	router.Mount(notifPath, notifHTTPHandler)

	return bootstrap.RunHTTPServer(ctx, cfg, serviceName, router)
}

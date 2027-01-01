// Package main is the entry point for the billing domain service binary backed
// exclusively by billing_db.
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

	authv1 "github.com/firstaxel/monitoring/gen/auth/v1"
	"github.com/firstaxel/monitoring/gen/auth/v1/authv1connect"
	"github.com/firstaxel/monitoring/gen/billing/v1/billingv1connect"
	"github.com/firstaxel/monitoring/pkg/billing"
	"github.com/firstaxel/monitoring/pkg/bootstrap"
	billingdb "github.com/firstaxel/monitoring/pkg/db/billing"
	"github.com/firstaxel/monitoring/pkg/db/migrate"
	"github.com/firstaxel/monitoring/pkg/env"
	"github.com/firstaxel/monitoring/pkg/handler"
	"github.com/firstaxel/monitoring/pkg/log"
	"github.com/firstaxel/monitoring/pkg/middleware"
	"github.com/firstaxel/monitoring/pkg/service"
	"github.com/firstaxel/monitoring/pkg/telemetry"
)

const serviceName = "billing"

type remoteMemberCounter struct {
	client authv1connect.AuthServiceClient
}

func (c remoteMemberCounter) CountMembers(ctx context.Context, orgID string) (int64, error) {
	resp, err := c.client.CountOrgMembers(ctx, connect.NewRequest(&authv1.CountOrgMembersRequest{
		OrgId: orgID,
	}))
	if err != nil {
		return 0, fmt.Errorf("count remote org members: %w", err)
	}

	return resp.Msg.GetCount(), nil
}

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

	billingURL, err := cfg.BillingDatabaseURL()
	if err != nil {
		return err
	}

	if cfg.AutoMigrate {
		if err := migrate.UpPostgres(ctx, billingURL, billingdb.Migrations, "migrations"); err != nil {
			return fmt.Errorf("migrate billing database: %w", err)
		}
	}

	billingDB, err := billingdb.New(ctx, billingURL)
	if err != nil {
		return fmt.Errorf("connect billing database: %w", err)
	}
	defer billingDB.Close()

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

	svcOpts := []service.BillingOption{
		service.WithBillingEventBus(bus),
	}
	if secretKey := strings.TrimSpace(cfg.StripeSecretKey); secretKey != "" {
		stripeClient, err := billing.NewStripeClient(billing.StripeConfig{
			SecretKey: secretKey,
		})
		if err != nil {
			return fmt.Errorf("configure Stripe client: %w", err)
		}
		svcOpts = append(svcOpts, service.WithBillingStripeClient(stripeClient))
	} else {
		slog.WarnContext(ctx, "missing STRIPE_SECRET_KEY; checkout, portal, and meter sync are disabled")
	}

	if webhookSecret := strings.TrimSpace(cfg.StripeWebhookSecret); webhookSecret != "" {
		svcOpts = append(svcOpts, service.WithBillingWebhookSecret(webhookSecret))
	}

	if meterEvent := strings.TrimSpace(cfg.StripeMeterEventName); meterEvent != "" {
		svcOpts = append(svcOpts, service.WithStripeMeterEventName(meterEvent))
	}

	billingSvc := service.NewBillingService(billingDB, svcOpts...)

	var quotaEnforcer billing.QuotaEnforcer
	if cfg.BillingEnabled {
		quotaOpts := []billing.EnforcerOption{
			billing.WithEventBus(bus),
		}
		if authServiceURL := strings.TrimSpace(cfg.AuthServiceURL); authServiceURL != "" {
			authClient := authv1connect.NewAuthServiceClient(
				bootstrap.NewInternalHTTPClient(0),
				authServiceURL,
				connect.WithInterceptors(
					tel.ConnectInterceptor(),
					middleware.InternalServiceClientInterceptor(cfg.InternalAuthSecret, serviceName),
				),
			)
			quotaOpts = append(quotaOpts, billing.WithMemberCounter(remoteMemberCounter{client: authClient}))
		} else {
			slog.WarnContext(ctx, "AUTH_SERVICE_URL is unset; max_members checks will fail closed for limited plans")
		}

		enforcer, err := billing.NewStripeQuotaEnforcer(billingDB, quotaOpts...)
		if err != nil {
			return fmt.Errorf("create Stripe quota enforcer: %w", err)
		}
		quotaEnforcer = enforcer
	} else {
		slog.InfoContext(ctx, "billing disabled; using noop quota enforcer",
			slog.Int("default_retention_days", max(cfg.DefaultRetentionDays, 0)),
		)
		quotaEnforcer = billing.NewNoopQuotaEnforcer(cfg.DefaultRetentionDays)
	}

	internalAuth := middleware.InternalAuthInterceptor(
		cfg.InternalAuthSecret,
		authMode,
		cfg.DefaultTenantID,
		middleware.WithInternalOnlyProcedures(
			billingv1connect.BillingServiceCheckStartRunProcedure,
			billingv1connect.BillingServiceCheckAddMemberProcedure,
			billingv1connect.BillingServiceGetRetentionDaysProcedure,
		),
		middleware.WithInternalProcedureCallers(map[string][]string{
			billingv1connect.BillingServiceCheckStartRunProcedure:    {"journal"},
			billingv1connect.BillingServiceCheckAddMemberProcedure:   {"auth"},
			billingv1connect.BillingServiceGetRetentionDaysProcedure: {"worker", "journal"},
		}),
	)

	billingHandler := handler.NewBillingHandler(billingSvc, handler.WithQuotaEnforcer(quotaEnforcer))

	router := bootstrap.NewServiceRouter(tel, billingDB)
	// Stripe webhooks are authenticated by Stripe-Signature HMAC rather than
	// internal service headers so Stripe (or a reverse proxy) can deliver them.
	router.Post("/webhooks/stripe", billingHandler.StripeWebhook)

	billingPath, billingHTTPHandler := billingv1connect.NewBillingServiceHandler(
		billingHandler,
		connect.WithInterceptors(tel.ConnectInterceptor(), internalAuth),
	)
	router.Mount(billingPath, billingHTTPHandler)

	return bootstrap.RunHTTPServer(ctx, cfg, serviceName, router)
}

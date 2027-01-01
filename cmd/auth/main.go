// Package main is the entry point for the auth domain service binary backed
// exclusively by auth_db.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"connectrpc.com/connect"

	"github.com/firstaxel/monitoring/gen/auth/v1/authv1connect"
	billingv1 "github.com/firstaxel/monitoring/gen/billing/v1"
	"github.com/firstaxel/monitoring/gen/billing/v1/billingv1connect"
	"github.com/firstaxel/monitoring/pkg/apperr"
	"github.com/firstaxel/monitoring/pkg/bootstrap"
	authdb "github.com/firstaxel/monitoring/pkg/db/auth"
	"github.com/firstaxel/monitoring/pkg/db/migrate"
	"github.com/firstaxel/monitoring/pkg/env"
	"github.com/firstaxel/monitoring/pkg/handler"
	"github.com/firstaxel/monitoring/pkg/log"
	"github.com/firstaxel/monitoring/pkg/middleware"
	"github.com/firstaxel/monitoring/pkg/secretbox"
	"github.com/firstaxel/monitoring/pkg/service"
	"github.com/firstaxel/monitoring/pkg/telemetry"
)

const serviceName = "auth"

type remoteMemberQuota struct {
	client billingv1connect.BillingServiceClient
}

func (q remoteMemberQuota) CheckAddMember(ctx context.Context, orgID string) error {
	_, err := q.client.CheckAddMember(ctx, connect.NewRequest(&billingv1.CheckAddMemberRequest{
		OrgId: orgID,
	}))
	if err == nil {
		return nil
	}

	if connectErr, ok := errors.AsType[*connect.Error](err); ok && connectErr.Code() == connect.CodeResourceExhausted {
		return apperr.New(http.StatusTooManyRequests, connectErr.Message(), nil)
	}

	return fmt.Errorf("check member quota: %w", err)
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

	if strings.TrimSpace(cfg.JWTSigningKey) == "" {
		return errors.New("JWT_SIGNING_KEY is required")
	}

	adminEmail := strings.TrimSpace(cfg.BootstrapAdminEmail)
	adminPassword := cfg.BootstrapAdminPassword
	if (adminEmail == "") != (adminPassword == "") {
		return errors.New("BOOTSTRAP_ADMIN_EMAIL and BOOTSTRAP_ADMIN_PASSWORD must both be set")
	}

	authURL, err := cfg.AuthDatabaseURL()
	if err != nil {
		return err
	}

	if cfg.AutoMigrate {
		if err := migrate.UpPostgres(ctx, authURL, authdb.Migrations, "migrations"); err != nil {
			return fmt.Errorf("migrate auth database: %w", err)
		}
	}

	authDB, err := authdb.New(ctx, authURL)
	if err != nil {
		return fmt.Errorf("connect auth database: %w", err)
	}
	defer authDB.Close()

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

	opts := []service.AuthOption{
		service.WithAuthEventBus(bus),
	}

	if cfg.BillingEnabled {
		billingURL := strings.TrimSpace(cfg.BillingServiceURL)
		if billingURL == "" {
			return errors.New("BILLING_SERVICE_URL is required when BILLING_ENABLED=true")
		}

		billingClient := billingv1connect.NewBillingServiceClient(
			bootstrap.NewInternalHTTPClient(0),
			billingURL,
			connect.WithInterceptors(
				tel.ConnectInterceptor(),
				middleware.InternalServiceClientInterceptor(cfg.InternalAuthSecret, serviceName),
			),
		)
		opts = append(opts, service.WithMemberQuotaEnforcer(remoteMemberQuota{client: billingClient}))
	}

	var encKey []byte
	if strings.TrimSpace(cfg.EncryptionKey) != "" {
		parsedKey, parseErr := secretbox.ParseKey(cfg.EncryptionKey)
		if parseErr != nil {
			return fmt.Errorf("parse ENCRYPTION_KEY: %w", parseErr)
		}
		encKey = parsedKey
	} else {
		slog.WarnContext(ctx, "ENCRYPTION_KEY is unset; device-code CLI login approval is unavailable")
	}

	authSvc, err := service.NewAuthService(authDB, service.AuthConfig{
		JWTSigningKey:               cfg.JWTSigningKey,
		EncryptionKey:               encKey,
		AppPublicURL:                cfg.AppPublicURL,
		AllowSignup:                 cfg.AllowSignup,
		RequireVerifiedEmailForKeys: authMode == middleware.AuthModeEnforced,
		GitHubClientID:              cfg.GitHubClientID,
		GitHubClientSecret:          cfg.GitHubClientSecret,
		GoogleClientID:              cfg.GoogleClientID,
		GoogleClientSecret:          cfg.GoogleClientSecret,
	}, opts...)
	if err != nil {
		return fmt.Errorf("create auth service: %w", err)
	}

	if adminEmail != "" && adminPassword != "" {
		res, err := authSvc.BootstrapAdmin(ctx, adminEmail, adminPassword, cfg.BootstrapAdminOrg)
		if err != nil {
			return fmt.Errorf("bootstrap admin: %w", err)
		}
		if res.Created {
			slog.InfoContext(ctx, "bootstrapped initial admin account",
				slog.String("user_id", res.User.ID),
				slog.String("org_id", res.Organization.ID),
			)
		}
	}

	internalAuth := middleware.InternalAuthInterceptor(
		cfg.InternalAuthSecret,
		authMode,
		cfg.DefaultTenantID,
		middleware.WithPublicProcedures(
			authv1connect.AuthServiceRegisterProcedure,
			authv1connect.AuthServiceLoginProcedure,
			authv1connect.AuthServiceRefreshTokenProcedure,
			authv1connect.AuthServiceOAuthCallbackProcedure,
			authv1connect.AuthServiceVerifyEmailProcedure,
			authv1connect.AuthServiceStartDeviceAuthProcedure,
			authv1connect.AuthServicePollDeviceAuthProcedure,
		),
		middleware.WithInternalOnlyProcedures(
			authv1connect.AuthServiceAuthenticateBearerProcedure,
			authv1connect.AuthServiceCountOrgMembersProcedure,
		),
		middleware.WithInternalProcedureCallers(map[string][]string{
			authv1connect.AuthServiceAuthenticateBearerProcedure: {"gateway"},
			authv1connect.AuthServiceCountOrgMembersProcedure:    {"billing"},
		}),
	)

	router := bootstrap.NewServiceRouter(tel, authDB)
	authPath, authHTTPHandler := authv1connect.NewAuthServiceHandler(
		handler.NewAuthHandler(authSvc),
		connect.WithInterceptors(tel.ConnectInterceptor(), internalAuth),
	)
	router.Mount(authPath, authHTTPHandler)

	return bootstrap.RunHTTPServer(ctx, cfg, serviceName, router)
}

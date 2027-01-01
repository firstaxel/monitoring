// Package main is the entry point for the journal domain service binary backed
// exclusively by journal_db.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"connectrpc.com/connect"

	billingv1 "github.com/firstaxel/monitoring/gen/billing/v1"
	"github.com/firstaxel/monitoring/gen/billing/v1/billingv1connect"
	"github.com/firstaxel/monitoring/gen/ingest/v1/ingestv1connect"
	"github.com/firstaxel/monitoring/gen/journal/v1/journalv1connect"
	policyv1 "github.com/firstaxel/monitoring/gen/policy/v1"
	"github.com/firstaxel/monitoring/gen/policy/v1/policyv1connect"
	"github.com/firstaxel/monitoring/pkg/adapter"
	"github.com/firstaxel/monitoring/pkg/apperr"
	"github.com/firstaxel/monitoring/pkg/billing"
	"github.com/firstaxel/monitoring/pkg/bootstrap"
	journaldb "github.com/firstaxel/monitoring/pkg/db/journal"
	"github.com/firstaxel/monitoring/pkg/db/migrate"
	"github.com/firstaxel/monitoring/pkg/env"
	"github.com/firstaxel/monitoring/pkg/handler"
	"github.com/firstaxel/monitoring/pkg/log"
	"github.com/firstaxel/monitoring/pkg/middleware"
	"github.com/firstaxel/monitoring/pkg/netutil"
	"github.com/firstaxel/monitoring/pkg/policy"
	"github.com/firstaxel/monitoring/pkg/service"
	"github.com/firstaxel/monitoring/pkg/telemetry"
)

const serviceName = "journal"

type remotePolicyClient struct {
	client   policyv1connect.PolicyServiceClient
	fallback *policy.Engine
}

var (
	_ service.PolicyProvider      = (*remotePolicyClient)(nil)
	_ handler.IngestPolicyService = (*remotePolicyClient)(nil)
	_ adapter.SecretResolver      = (*remotePolicyClient)(nil)
)

func (c *remotePolicyClient) GetPolicy(ctx context.Context, tenantID string) (service.Policy, error) {
	req := &policyv1.GetPolicyRequest{}
	if trimmed := strings.TrimSpace(tenantID); trimmed != "" {
		req.TenantId = new(trimmed)
	}

	resp, err := c.client.GetPolicy(ctx, connect.NewRequest(req))
	if err != nil {
		return service.Policy{}, fmt.Errorf("fetch remote policy: %w", err)
	}

	pbPol := resp.Msg.GetPolicy()
	if pbPol == nil {
		return service.Policy{}, errors.New("policy service returned empty policy")
	}

	var updatedAt time.Time
	if pbPol.UpdatedAt != nil && pbPol.UpdatedAt.IsValid() {
		updatedAt = pbPol.UpdatedAt.AsTime().UTC()
	}

	return service.Policy{
		TenantID:   pbPol.GetTenantId(),
		ConfigJSON: json.RawMessage(pbPol.GetConfigJson()),
		Version:    pbPol.GetVersion(),
		UpdatedAt:  updatedAt,
		IsDefault:  pbPol.GetIsDefault(),
	}, nil
}

func (c *remotePolicyClient) ActiveEngine(ctx context.Context, tenantID string) (*policy.Engine, error) {
	pol, err := c.GetPolicy(ctx, tenantID)
	if err != nil {
		return nil, err
	}

	if len(strings.TrimSpace(string(pol.ConfigJSON))) == 0 {
		if c.fallback != nil {
			return c.fallback, nil
		}

		return policy.NewDefault(), nil
	}

	engine, err := policy.Parse(pol.ConfigJSON)
	if err != nil {
		return nil, fmt.Errorf("parse remote policy config: %w", err)
	}

	return engine, nil
}

func (c *remotePolicyClient) Resolve(ctx context.Context, orgID, name string) (string, error) {
	resp, err := c.client.ResolveConnectorSecret(ctx, connect.NewRequest(&policyv1.ResolveConnectorSecretRequest{
		OrgId: orgID,
		Name:  name,
	}))
	if err != nil {
		if connectErr, ok := errors.AsType[*connect.Error](err); ok && connectErr.Code() == connect.CodeNotFound {
			return "", fmt.Errorf("resolve remote connector secret: %w", apperr.ErrNotFound)
		}

		return "", fmt.Errorf("resolve remote connector secret: %w", err)
	}

	return resp.Msg.GetValue(), nil
}

type remoteRunQuota struct {
	client billingv1connect.BillingServiceClient
}

func (q remoteRunQuota) CheckStartRun(ctx context.Context, orgID string) error {
	_, err := q.client.CheckStartRun(ctx, connect.NewRequest(&billingv1.CheckStartRunRequest{
		OrgId: orgID,
	}))
	if err == nil {
		return nil
	}

	if connectErr, ok := errors.AsType[*connect.Error](err); ok && connectErr.Code() == connect.CodeResourceExhausted {
		return apperr.New(http.StatusTooManyRequests, connectErr.Message(), nil)
	}

	return fmt.Errorf("check start run quota: %w", err)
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

	policyURL := strings.TrimSpace(cfg.PolicyServiceURL)
	if policyURL == "" {
		return errors.New("POLICY_SERVICE_URL is required")
	}

	journalURL, err := cfg.JournalDatabaseURL()
	if err != nil {
		return err
	}

	if cfg.AutoMigrate {
		if err := migrate.UpPostgres(ctx, journalURL, journaldb.Migrations, "migrations"); err != nil {
			return fmt.Errorf("migrate journal database: %w", err)
		}
	}

	journalDB, err := journaldb.New(ctx, journalURL)
	if err != nil {
		return fmt.Errorf("connect journal database: %w", err)
	}
	defer journalDB.Close()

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

	internalClientInterceptor := middleware.InternalServiceClientInterceptor(cfg.InternalAuthSecret, serviceName)
	internalHTTP := bootstrap.NewInternalHTTPClient(0)

	policyClient := &remotePolicyClient{
		client: policyv1connect.NewPolicyServiceClient(
			internalHTTP,
			policyURL,
			connect.WithInterceptors(tel.ConnectInterceptor(), internalClientInterceptor),
		),
		fallback: startupEngine,
	}

	var quotaEnforcer service.RunQuotaEnforcer = billing.NewNoopQuotaEnforcer(cfg.DefaultRetentionDays)
	if cfg.BillingEnabled {
		billingURL := strings.TrimSpace(cfg.BillingServiceURL)
		if billingURL == "" {
			return errors.New("BILLING_SERVICE_URL is required when BILLING_ENABLED=true")
		}

		billingClient := billingv1connect.NewBillingServiceClient(
			internalHTTP,
			billingURL,
			connect.WithInterceptors(tel.ConnectInterceptor(), internalClientInterceptor),
		)
		quotaEnforcer = remoteRunQuota{client: billingClient}
	}

	multiTenantLocked := authMode == middleware.AuthModeEnforced && !cfg.AllowServerLocalAdapters
	adapterOpts := bootstrap.AdapterOptions{
		SecretResolver: policyClient,
	}
	targetDBURL := cfg.TargetDatabaseURL
	if multiTenantLocked {
		adapterOpts.RESTClient = netutil.NewSSRFProtectedHTTPClient(false)
		adapterOpts.DisableEnvAuth = true
		if strings.TrimSpace(targetDBURL) != "" {
			slog.WarnContext(ctx, "ignoring TARGET_DATABASE_URL while server-local adapters are disabled")
			targetDBURL = ""
		}
	}

	registry, closeAdapters, err := bootstrap.NewAdapterRegistryWithOptions(ctx, startupEngine.Config(), targetDBURL, adapterOpts)
	if err != nil {
		return err
	}
	defer closeAdapters()

	journalSvc := service.NewJournalService(
		journalDB,
		policyClient,
		registry,
		service.WithJournalEventBus(bus),
		service.WithJournalMetrics(tel),
		service.WithQuotaEnforcer(quotaEnforcer),
		service.WithDisableServerLocalAdapters(multiTenantLocked),
	)
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
		defer cancel()
		journalSvc.CloseRollbackLeases(shutdownCtx)
	}()

	internalAuth := middleware.InternalAuthInterceptor(cfg.InternalAuthSecret, authMode, cfg.DefaultTenantID)
	handlerOpts := connect.WithInterceptors(tel.ConnectInterceptor(), internalAuth)

	router := bootstrap.NewServiceRouter(tel, journalDB)

	journalPath, journalHTTPHandler := journalv1connect.NewRunServiceHandler(
		handler.NewJournalHandler(journalSvc, cfg.DefaultTenantID, handler.WithStreamMetrics(tel)),
		handlerOpts,
	)
	router.Mount(journalPath, bootstrap.ClearStreamWriteDeadline(journalv1connect.RunServiceWatchRunProcedure, journalHTTPHandler))

	ingestPath, ingestHTTPHandler := ingestv1connect.NewIngestServiceHandler(
		handler.NewIngestHandler(policyClient, journalSvc, cfg.DefaultTenantID),
		handlerOpts,
	)
	router.Mount(ingestPath, ingestHTTPHandler)

	return bootstrap.RunHTTPServer(ctx, cfg, serviceName, router)
}

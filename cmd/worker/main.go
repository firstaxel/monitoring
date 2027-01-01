// Package main is the entry point for the dedicated background worker binary
// that consumes JetStream events/jobs and executes advisory-locked schedules.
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
	"strings"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/firstaxel/monitoring/pkg/billing"
	"github.com/firstaxel/monitoring/pkg/bootstrap"
	authdb "github.com/firstaxel/monitoring/pkg/db/auth"
	billingdb "github.com/firstaxel/monitoring/pkg/db/billing"
	journaldb "github.com/firstaxel/monitoring/pkg/db/journal"
	"github.com/firstaxel/monitoring/pkg/db/migrate"
	notificationdb "github.com/firstaxel/monitoring/pkg/db/notification"
	"github.com/firstaxel/monitoring/pkg/email"
	"github.com/firstaxel/monitoring/pkg/env"
	"github.com/firstaxel/monitoring/pkg/events"
	"github.com/firstaxel/monitoring/pkg/handler"
	"github.com/firstaxel/monitoring/pkg/log"
	"github.com/firstaxel/monitoring/pkg/middleware"
	"github.com/firstaxel/monitoring/pkg/notify"
	"github.com/firstaxel/monitoring/pkg/secretbox"
	"github.com/firstaxel/monitoring/pkg/service"
	"github.com/firstaxel/monitoring/pkg/workerjobs"
)

const (
	defaultReadHeaderTimeout = 5 * time.Second
	defaultReadTimeout       = 10 * time.Second
	defaultWriteTimeout      = 10 * time.Second
	defaultIdleTimeout       = 60 * time.Second
	defaultShutdownTimeout   = 10 * time.Second
	defaultHealthAddr        = ":8081"
)

// workerConfig holds environment configuration scoped to cmd/worker until
// Wave 2 config consolidation merges these fields into bootstrap.Config.
type workerConfig struct {
	LogLevel              slog.Level    `env:"LOG_LEVEL,default=info"`
	LogFormat             log.Format    `env:"LOG_FORMAT,default=auto"`
	WorkerHealthAddr      string        `env:"WORKER_HEALTH_ADDR,default=:8081"`
	ShutdownTimeout       time.Duration `env:"SHUTDOWN_TIMEOUT,default=10s"`
	NATSURL               string        `env:"NATS_URL"`
	DatabaseURL           string        `env:"DATABASE_URL"`
	JournalDBURL          string        `env:"JOURNAL_DATABASE_URL"`
	AuthDBURL             string        `env:"AUTH_DATABASE_URL"`
	NotificationDBURL     string        `env:"NOTIFICATION_DATABASE_URL"`
	BillingDBURL          string        `env:"BILLING_DATABASE_URL"`
	AutoMigrate           bool          `env:"AUTO_MIGRATE,default=false"`
	BillingEnabled        bool          `env:"BILLING_ENABLED,default=false"`
	DefaultRetentionDays  int           `env:"DEFAULT_RETENTION_DAYS,default=0"`
	EncryptionKey         string        `env:"ENCRYPTION_KEY"`
	AllowPrivateWebhooks  bool          `env:"ALLOW_PRIVATE_WEBHOOKS,default=false"`
	EmailProvider         string        `env:"EMAIL_PROVIDER,default=smtp"`
	EmailFrom             string        `env:"EMAIL_FROM"`
	SMTPHost              string        `env:"SMTP_HOST,default=localhost"`
	SMTPPort              int           `env:"SMTP_PORT,default=1025"`
	SMTPUser              string        `env:"SMTP_USER"`
	SMTPPass              string        `env:"SMTP_PASS"`
	SMTPFrom              string        `env:"SMTP_FROM,default=noreply@agent-undo.local"`
	SMTPUseTLS            bool          `env:"SMTP_USE_TLS,default=false"`
	SMTPRequireTLS        bool          `env:"SMTP_REQUIRE_TLS,default=false"`
	SMTPAllowInsecureAuth bool          `env:"SMTP_ALLOW_INSECURE_AUTH,default=false"`
	ResendAPIKey          string        `env:"RESEND_API_KEY"`
	StripeSecretKey       string        `env:"STRIPE_SECRET_KEY"`
	StripeWebhookSecret   string        `env:"STRIPE_WEBHOOK_SECRET"`
	StripeMeterEventName  string        `env:"STRIPE_METER_EVENT_NAME"`
}

func (c *workerConfig) journalDatabaseURL() string {
	if trimmed := strings.TrimSpace(c.JournalDBURL); trimmed != "" {
		return trimmed
	}

	return strings.TrimSpace(c.DatabaseURL)
}

func (c *workerConfig) healthAddr() string {
	if trimmed := strings.TrimSpace(c.WorkerHealthAddr); trimmed != "" {
		return trimmed
	}

	return defaultHealthAddr
}

func (c *workerConfig) shutdownTimeout() time.Duration {
	if c.ShutdownTimeout > 0 {
		return c.ShutdownTimeout
	}

	return defaultShutdownTimeout
}

type workerDatabases struct {
	journal      *journaldb.DB
	auth         *authdb.DB
	notification *notificationdb.DB
	billing      *billingdb.DB
}

func (d *workerDatabases) close() {
	if d.billing != nil {
		d.billing.Close()
	}
	if d.notification != nil {
		d.notification.Close()
	}
	if d.auth != nil {
		d.auth.Close()
	}
	if d.journal != nil {
		d.journal.Close()
	}
}

func (d *workerDatabases) pingers() []handler.Pinger {
	var pingers []handler.Pinger
	if d.journal != nil {
		pingers = append(pingers, d.journal)
	}
	if d.auth != nil {
		pingers = append(pingers, d.auth)
	}
	if d.notification != nil {
		pingers = append(pingers, d.notification)
	}
	if d.billing != nil {
		pingers = append(pingers, d.billing)
	}

	return pingers
}

func main() {
	if err := run(); err != nil {
		slog.Error("fatal error", slog.Any("error", err))
		os.Exit(1)
	}
}

// run starts the background worker consumers, cron scheduler, and health probe
// server with signal-aware graceful shutdown. A second signal terminates the
// process immediately.
func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	context.AfterFunc(ctx, stop)

	cfg, err := env.New[workerConfig]()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	log.Configure(cfg.LogLevel, cfg.LogFormat)
	bootstrap.LogBuildInfo(ctx)

	if cfg.BillingEnabled && strings.TrimSpace(cfg.BillingDBURL) == "" {
		return errors.New("BILLING_DATABASE_URL is required when BILLING_ENABLED=true")
	}

	if strings.TrimSpace(cfg.NotificationDBURL) != "" && strings.TrimSpace(cfg.EncryptionKey) == "" {
		return errors.New("ENCRYPTION_KEY is required when NOTIFICATION_DATABASE_URL is set")
	}

	if cfg.AutoMigrate {
		if err := autoMigrate(ctx, cfg); err != nil {
			return err
		}
	}

	dbs, err := connectDatabases(ctx, cfg)
	if err != nil {
		return err
	}
	defer dbs.close()

	bus, err := buildEventBus(ctx, cfg)
	if err != nil {
		return err
	}

	subCtx, subCancel := context.WithCancel(context.Background())
	busClosed := false
	defer func() {
		if !busClosed {
			subCancel()
			if closeErr := bus.Close(); closeErr != nil {
				slog.WarnContext(ctx, "failed to close event bus", slog.Any("error", closeErr))
			}
		}
	}()

	emailSender, err := buildEmailSender(cfg)
	if err != nil {
		return err
	}

	dispatcher := notify.NewDispatcher(notify.WithAllowPrivate(cfg.AllowPrivateWebhooks))

	notificationSvc, err := buildNotificationService(dbs.notification, cfg, bus, emailSender, dispatcher)
	if err != nil {
		return err
	}

	billingSvc, quotaEnforcer, err := buildBilling(ctx, dbs.billing, cfg, bus)
	if err != nil {
		return err
	}

	consumerCfg := workerjobs.ConsumerConfig{
		Bus:         bus,
		EmailSender: emailSender,
	}
	if notificationSvc != nil {
		consumerCfg.EventEvaluator = notificationSvc
		consumerCfg.Notifications = notificationSvc
	}
	if billingSvc != nil {
		consumerCfg.UsageRecorder = billingSvc
		consumerCfg.MeteringEnabled = true
	}

	consumers, err := workerjobs.RegisterConsumers(subCtx, consumerCfg)
	if err != nil {
		return fmt.Errorf("register event consumers: %w", err)
	}
	slog.InfoContext(ctx, "registered event consumers", slog.Any("consumers", consumers))

	schedulerCfg := workerjobs.SchedulerConfig{
		RetentionLookup:      quotaEnforcer,
		DefaultRetentionDays: cfg.DefaultRetentionDays,
	}
	if dbs.journal != nil && (cfg.BillingEnabled || cfg.DefaultRetentionDays > 0) {
		schedulerCfg.RetentionStore = dbs.journal
	} else {
		slog.InfoContext(ctx, "snapshot retention pruning disabled")
	}
	if billingSvc != nil {
		// Leave BillingLocker nil because BillingService.FlushUnsyncedUsage
		// already coordinates via billingDB.TryAdvisoryLock internally;
		// wrapping it here would pin two pool connections simultaneously.
		schedulerCfg.UsageFlusher = billingSvc
	}
	if dbs.auth != nil {
		schedulerCfg.AuthCleaner = dbs.auth
	}

	scheduler, err := workerjobs.NewScheduler(schedulerCfg)
	if err != nil {
		return fmt.Errorf("create scheduler: %w", err)
	}

	cronCtx, cronCancel := context.WithCancel(context.Background())
	cronDone := make(chan struct{})
	go func() {
		defer close(cronDone)
		scheduler.Run(cronCtx)
	}()
	slog.InfoContext(ctx, "started scheduled jobs", slog.Any("jobs", scheduler.EnabledJobs()))

	healthServer, listener, err := startHealthListener(ctx, cfg.healthAddr(), dbs.pingers())
	if err != nil {
		cronCancel()
		drainErr := drainBus(bus, subCancel, cfg.shutdownTimeout())
		busClosed = true
		waitErr := waitCronDone(cronDone, cfg.shutdownTimeout())

		return errors.Join(err, drainErr, waitErr)
	}

	slog.InfoContext(ctx, "worker health server listening", slog.String("addr", listener.Addr().String()))

	healthResult := make(chan error, 1)
	go func() {
		healthResult <- healthServer.Serve(listener)
	}()

	var healthErr error
	healthFinished := false

	select {
	case err := <-healthResult:
		healthErr = serverError(err)
		healthFinished = true
	case <-ctx.Done():
		slog.InfoContext(ctx, "shutting down worker", slog.Any("cause", context.Cause(ctx)))
	}

	shutdownTimeout := cfg.shutdownTimeout()
	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancelShutdown()

	// Stop scheduling new ticks and stop serving readiness traffic before
	// draining in-flight JetStream messages and closing database pools.
	cronCancel()

	shutdownHealthErr := shutdownServer(shutdownCtx, healthServer)
	if !healthFinished {
		healthErr = serverError(<-healthResult)
	}

	drainErr := drainBusWithContext(shutdownCtx, bus, subCancel)
	busClosed = true

	cronWaitErr := waitCronDoneWithContext(shutdownCtx, cronDone)

	return errors.Join(healthErr, shutdownHealthErr, drainErr, cronWaitErr)
}

func autoMigrate(ctx context.Context, cfg *workerConfig) error {
	targets := []struct {
		name       string
		url        string
		migrations fs.FS
	}{
		{name: "journal", url: cfg.journalDatabaseURL(), migrations: journaldb.Migrations},
		{name: "auth", url: strings.TrimSpace(cfg.AuthDBURL), migrations: authdb.Migrations},
		{name: "notification", url: strings.TrimSpace(cfg.NotificationDBURL), migrations: notificationdb.Migrations},
	}

	if cfg.BillingEnabled {
		targets = append(targets, struct {
			name       string
			url        string
			migrations fs.FS
		}{
			name:       "billing",
			url:        strings.TrimSpace(cfg.BillingDBURL),
			migrations: billingdb.Migrations,
		})
	}

	for _, target := range targets {
		if target.url == "" {
			continue
		}

		if err := migrate.UpPostgres(ctx, target.url, target.migrations, "migrations"); err != nil {
			return fmt.Errorf("migrate %s database: %w", target.name, err)
		}
	}

	return nil
}

func connectDatabases(ctx context.Context, cfg *workerConfig) (*workerDatabases, error) {
	dbs := &workerDatabases{}

	if journalURL := cfg.journalDatabaseURL(); journalURL != "" {
		db, err := journaldb.New(ctx, journalURL)
		if err != nil {
			dbs.close()
			return nil, fmt.Errorf("connect journal database: %w", err)
		}
		dbs.journal = db
	}

	if authURL := strings.TrimSpace(cfg.AuthDBURL); authURL != "" {
		db, err := authdb.New(ctx, authURL)
		if err != nil {
			dbs.close()
			return nil, fmt.Errorf("connect auth database: %w", err)
		}
		dbs.auth = db
	}

	if notificationURL := strings.TrimSpace(cfg.NotificationDBURL); notificationURL != "" {
		db, err := notificationdb.New(ctx, notificationURL)
		if err != nil {
			dbs.close()
			return nil, fmt.Errorf("connect notification database: %w", err)
		}
		dbs.notification = db
	}

	if cfg.BillingEnabled {
		db, err := billingdb.New(ctx, strings.TrimSpace(cfg.BillingDBURL))
		if err != nil {
			dbs.close()
			return nil, fmt.Errorf("connect billing database: %w", err)
		}
		dbs.billing = db
	}

	if len(dbs.pingers()) == 0 {
		slog.WarnContext(ctx, "no databases configured for worker; readiness probe will return unavailable")
	}

	return dbs, nil
}

func buildEventBus(ctx context.Context, cfg *workerConfig) (events.Bus, error) {
	if natsURL := strings.TrimSpace(cfg.NATSURL); natsURL != "" {
		bus, err := events.NewNATSBus(ctx, natsURL, events.WithConnectionName("worker"))
		if err != nil {
			return nil, fmt.Errorf("connect nats event bus: %w", err)
		}

		slog.InfoContext(ctx, "connected to NATS JetStream event bus")

		return bus, nil
	}

	slog.WarnContext(ctx, "no NATS_URL configured; falling back to in-memory event bus")

	return events.NewMemoryBus(events.DefaultMemoryBufferSize), nil
}

func buildEmailSender(cfg *workerConfig) (email.Sender, error) {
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

func buildNotificationService(
	notificationDB *notificationdb.DB,
	cfg *workerConfig,
	bus events.Bus,
	emailSender email.Sender,
	dispatcher notify.Dispatcher,
) (*service.NotificationService, error) {
	if notificationDB == nil {
		return nil, nil
	}

	encKey, err := secretbox.ParseKey(cfg.EncryptionKey)
	if err != nil {
		return nil, fmt.Errorf("parse ENCRYPTION_KEY: %w", err)
	}

	opts := []service.NotificationOption{
		service.WithNotificationBus(bus),
		service.WithNotificationDispatcher(dispatcher),
		service.WithNotificationAllowPrivate(cfg.AllowPrivateWebhooks),
	}
	if emailSender != nil {
		opts = append(opts, service.WithNotificationEmailSender(emailSender))
	}

	svc, err := service.NewNotificationService(notificationDB, encKey, opts...)
	if err != nil {
		return nil, fmt.Errorf("create notification service: %w", err)
	}

	return svc, nil
}

func buildBilling(
	ctx context.Context,
	billingDB *billingdb.DB,
	cfg *workerConfig,
	bus events.Bus,
) (*service.BillingService, billing.QuotaEnforcer, error) {
	if !cfg.BillingEnabled {
		slog.InfoContext(ctx, "billing disabled; using noop quota enforcer",
			slog.Int("default_retention_days", max(cfg.DefaultRetentionDays, 0)),
		)

		return nil, billing.NewNoopQuotaEnforcer(cfg.DefaultRetentionDays), nil
	}

	opts := []service.BillingOption{
		service.WithBillingEventBus(bus),
	}

	if secretKey := strings.TrimSpace(cfg.StripeSecretKey); secretKey != "" {
		stripeClient, err := billing.NewStripeClient(billing.StripeConfig{
			SecretKey: secretKey,
		})
		if err != nil {
			return nil, nil, fmt.Errorf("configure Stripe client: %w", err)
		}

		opts = append(opts, service.WithBillingStripeClient(stripeClient))
	} else {
		slog.WarnContext(ctx, "missing STRIPE_SECRET_KEY; usage buckets will be recorded locally without Stripe meter sync")
	}

	if webhookSecret := strings.TrimSpace(cfg.StripeWebhookSecret); webhookSecret != "" {
		opts = append(opts, service.WithBillingWebhookSecret(webhookSecret))
	}

	if meterEvent := strings.TrimSpace(cfg.StripeMeterEventName); meterEvent != "" && meterEvent != billing.MetricActionsIntercepted {
		slog.WarnContext(ctx, "ignoring STRIPE_METER_EVENT_NAME because BillingService emits bucket metric names",
			slog.String("configured_meter_event_name", meterEvent),
		)
	}

	billingSvc := service.NewBillingService(billingDB, opts...)
	quotaEnforcer, err := billing.NewStripeQuotaEnforcer(billingDB, billing.WithEventBus(bus))
	if err != nil {
		return nil, nil, fmt.Errorf("create Stripe quota enforcer: %w", err)
	}

	return billingSvc, quotaEnforcer, nil
}

func startHealthListener(ctx context.Context, addr string, pingers []handler.Pinger) (*http.Server, net.Listener, error) {
	router := chi.NewRouter()
	router.Use(middleware.RequestID)
	router.Use(middleware.Logger)
	router.Use(middleware.Recover)

	router.Get("/livez", handler.Live)
	router.Get("/readyz", handler.Ready(pingers...))

	server := &http.Server{
		Addr:              addr,
		Handler:           router,
		ReadHeaderTimeout: defaultReadHeaderTimeout,
		ReadTimeout:       defaultReadTimeout,
		WriteTimeout:      defaultWriteTimeout,
		IdleTimeout:       defaultIdleTimeout,
	}

	var listenConfig net.ListenConfig
	listener, err := listenConfig.Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("listen health server on %q: %w", addr, err)
	}

	return server, listener, nil
}

func shutdownServer(ctx context.Context, server *http.Server) error {
	if err := server.Shutdown(ctx); err != nil {
		closeErr := server.Close()
		if closeErr != nil {
			closeErr = fmt.Errorf("close health server: %w", closeErr)
		}

		return errors.Join(fmt.Errorf("shutdown health server: %w", err), closeErr)
	}

	return nil
}

func drainBus(bus events.Bus, cancelSubs context.CancelFunc, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	return drainBusWithContext(ctx, bus, cancelSubs)
}

func drainBusWithContext(ctx context.Context, bus events.Bus, cancelSubs context.CancelFunc) error {
	done := make(chan error, 1)
	go func() {
		done <- bus.Close()
	}()

	select {
	case err := <-done:
		cancelSubs()
		if err != nil {
			return fmt.Errorf("close event bus: %w", err)
		}

		return nil
	case <-ctx.Done():
		cancelSubs()
		return fmt.Errorf("drain event bus: %w", ctx.Err())
	}
}

func waitCronDone(done <-chan struct{}, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	return waitCronDoneWithContext(ctx, done)
}

func waitCronDoneWithContext(ctx context.Context, done <-chan struct{}) error {
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("wait for scheduled jobs: %w", ctx.Err())
	}
}

func serverError(err error) error {
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}

	return fmt.Errorf("serve health endpoint: %w", err)
}

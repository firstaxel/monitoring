// Package bootstrap provides shared configuration and dependency wiring for the
// monitoring server and standalone CLI binaries.
package bootstrap

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"runtime/debug"
	"strings"
	"time"

	"github.com/firstaxel/monitoring/pkg/adapter"
	journaldb "github.com/firstaxel/monitoring/pkg/db/journal"
	policydb "github.com/firstaxel/monitoring/pkg/db/policy"
	"github.com/firstaxel/monitoring/pkg/log"
	"github.com/firstaxel/monitoring/pkg/policy"
)

// Config holds the environment configuration shared by the domain service
// binaries, background worker, legacy monolith server, and CLI.
type Config struct {
	LogLevel                 slog.Level    `env:"LOG_LEVEL,default=info"`
	LogFormat                log.Format    `env:"LOG_FORMAT,default=auto"`
	DatabaseURL              string        `env:"DATABASE_URL"`
	AuthDBURL                string        `env:"AUTH_DATABASE_URL"`
	PolicyDBURL              string        `env:"POLICY_DATABASE_URL"`
	JournalDBURL             string        `env:"JOURNAL_DATABASE_URL"`
	NotificationDBURL        string        `env:"NOTIFICATION_DATABASE_URL"`
	BillingDBURL             string        `env:"BILLING_DATABASE_URL"`
	AutoMigrate              bool          `env:"AUTO_MIGRATE,default=false"`
	DefaultTenantID          string        `env:"DEFAULT_TENANT_ID,default=00000000-0000-0000-0000-000000000000"`
	CORSAllowedOrigins       string        `env:"CORS_ALLOWED_ORIGINS"`
	TrustedProxies           string        `env:"TRUSTED_PROXIES"`
	AuthCookieSecure         bool          `env:"AUTH_COOKIE_SECURE,default=true"`
	InternalAuthSecret       string        `env:"INTERNAL_AUTH_SECRET"`
	AuthServiceURL           string        `env:"AUTH_SERVICE_URL"`
	PolicyServiceURL         string        `env:"POLICY_SERVICE_URL"`
	JournalServiceURL        string        `env:"JOURNAL_SERVICE_URL"`
	NotificationServiceURL   string        `env:"NOTIFICATION_SERVICE_URL"`
	BillingServiceURL        string        `env:"BILLING_SERVICE_URL"`
	AuthMode                 string        `env:"AUTH_MODE,default=enforced"`
	AllowSignup              bool          `env:"ALLOW_SIGNUP,default=false"`
	BootstrapAdminEmail      string        `env:"BOOTSTRAP_ADMIN_EMAIL"`
	BootstrapAdminPassword   string        `env:"BOOTSTRAP_ADMIN_PASSWORD"`
	BootstrapAdminOrg        string        `env:"BOOTSTRAP_ADMIN_ORG,default=Default"`
	AllowServerLocalAdapters bool          `env:"ALLOW_SERVER_LOCAL_ADAPTERS,default=false"`
	JWTSigningKey            string        `env:"JWT_SIGNING_KEY"`
	EncryptionKey            string        `env:"ENCRYPTION_KEY"`
	AppPublicURL             string        `env:"APP_PUBLIC_URL,default=http://localhost:3000"`
	GitHubClientID           string        `env:"GITHUB_CLIENT_ID"`
	GitHubClientSecret       string        `env:"GITHUB_CLIENT_SECRET"`
	GoogleClientID           string        `env:"GOOGLE_CLIENT_ID"`
	GoogleClientSecret       string        `env:"GOOGLE_CLIENT_SECRET"`
	NATSURL                  string        `env:"NATS_URL"`
	RedisURL                 string        `env:"REDIS_URL"`
	EmailProvider            string        `env:"EMAIL_PROVIDER,default=smtp"`
	EmailFrom                string        `env:"EMAIL_FROM"`
	SMTPHost                 string        `env:"SMTP_HOST,default=localhost"`
	SMTPPort                 int           `env:"SMTP_PORT,default=1025"`
	SMTPUser                 string        `env:"SMTP_USER"`
	SMTPPass                 string        `env:"SMTP_PASS"`
	SMTPFrom                 string        `env:"SMTP_FROM,default=noreply@agent-undo.local"`
	SMTPUseTLS               bool          `env:"SMTP_USE_TLS,default=false"`
	SMTPRequireTLS           bool          `env:"SMTP_REQUIRE_TLS,default=false"`
	SMTPAllowInsecureAuth    bool          `env:"SMTP_ALLOW_INSECURE_AUTH,default=false"`
	ResendAPIKey             string        `env:"RESEND_API_KEY"`
	AllowPrivateWebhooks     bool          `env:"ALLOW_PRIVATE_WEBHOOKS,default=false"`
	DefaultRetentionDays     int           `env:"DEFAULT_RETENTION_DAYS,default=0"`
	BillingEnabled           bool          `env:"BILLING_ENABLED,default=false"`
	StripeSecretKey          string        `env:"STRIPE_SECRET_KEY"`
	StripeWebhookSecret      string        `env:"STRIPE_WEBHOOK_SECRET"`
	StripeMeterEventName     string        `env:"STRIPE_METER_EVENT_NAME"`
	OTELExporterOTLPEndpoint string        `env:"OTEL_EXPORTER_OTLP_ENDPOINT"`
	OTELExporterOTLPInsecure bool          `env:"OTEL_EXPORTER_OTLP_INSECURE,default=false"`
	WorkerHealthAddr         string        `env:"WORKER_HEALTH_ADDR,default=:8081"`
	GatewayMetricsAddr       string        `env:"GATEWAY_METRICS_ADDR"`
	TargetDatabaseURL        string        `env:"TARGET_DATABASE_URL"`
	PolicyFile               string        `env:"POLICY_FILE"`
	AgentUndoDBPath          string        `env:"AGENT_UNDO_DB_PATH"`
	AgentUndoServerURL       string        `env:"AGENT_UNDO_SERVER_URL"`
	AgentUndoAPIKey          string        `env:"AGENT_UNDO_API_KEY"`
	Port                     string        `env:"PORT,default=8080"`
	ReadTimeout              time.Duration `env:"READ_TIMEOUT,default=10s"`
	WriteTimeout             time.Duration `env:"WRITE_TIMEOUT,default=10s"`
	ShutdownTimeout          time.Duration `env:"SHUTDOWN_TIMEOUT,default=10s"`
}

// AuthDatabaseURL returns the configured auth database connection string,
// falling back to DatabaseURL when AUTH_DATABASE_URL is unset.
func (c *Config) AuthDatabaseURL() (string, error) {
	return resolveDatabaseURL(c.AuthDBURL, c.DatabaseURL, "AUTH_DATABASE_URL")
}

// PolicyDatabaseURL returns the configured policy database connection string,
// falling back to DatabaseURL when POLICY_DATABASE_URL is unset.
func (c *Config) PolicyDatabaseURL() (string, error) {
	return resolveDatabaseURL(c.PolicyDBURL, c.DatabaseURL, "POLICY_DATABASE_URL")
}

// JournalDatabaseURL returns the configured journal database connection string,
// falling back to DatabaseURL when JOURNAL_DATABASE_URL is unset.
func (c *Config) JournalDatabaseURL() (string, error) {
	return resolveDatabaseURL(c.JournalDBURL, c.DatabaseURL, "JOURNAL_DATABASE_URL")
}

// NotificationDatabaseURL returns the configured notification database
// connection string, falling back to DatabaseURL when NOTIFICATION_DATABASE_URL
// is unset.
func (c *Config) NotificationDatabaseURL() (string, error) {
	return resolveDatabaseURL(c.NotificationDBURL, c.DatabaseURL, "NOTIFICATION_DATABASE_URL")
}

// BillingDatabaseURL returns the configured billing database connection string,
// falling back to DatabaseURL when BILLING_DATABASE_URL is unset.
func (c *Config) BillingDatabaseURL() (string, error) {
	return resolveDatabaseURL(c.BillingDBURL, c.DatabaseURL, "BILLING_DATABASE_URL")
}

func resolveDatabaseURL(specific, fallback, envName string) (string, error) {
	if trimmed := strings.TrimSpace(specific); trimmed != "" {
		return trimmed, nil
	}

	if trimmed := strings.TrimSpace(fallback); trimmed != "" {
		return trimmed, nil
	}

	return "", fmt.Errorf("%s or DATABASE_URL is required", envName)
}

// CORSAllowedOriginsList returns the comma-separated CORS allowed origins,
// defaulting to common local frontend origins when unset.
func (c *Config) CORSAllowedOriginsList() []string {
	if strings.TrimSpace(c.CORSAllowedOrigins) == "" {
		return []string{"http://localhost:3000", "http://localhost:5173"}
	}

	var origins []string

	for part := range strings.SplitSeq(c.CORSAllowedOrigins, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			origins = append(origins, trimmed)
		}
	}

	return origins
}

// ConnectDualDBs connects to both the policy and journal databases configured
// on config. If connecting to the journal database fails, the policy database
// pool is closed before returning.
func ConnectDualDBs(ctx context.Context, config *Config) (*policydb.DB, *journaldb.DB, error) {
	policyURL, err := config.PolicyDatabaseURL()
	if err != nil {
		return nil, nil, err
	}

	journalURL, err := config.JournalDatabaseURL()
	if err != nil {
		return nil, nil, err
	}

	policyDB, err := policydb.New(ctx, policyURL)
	if err != nil {
		return nil, nil, fmt.Errorf("connect policy database: %w", err)
	}

	journalDB, err := journaldb.New(ctx, journalURL)
	if err != nil {
		policyDB.Close()

		return nil, nil, fmt.Errorf("connect journal database: %w", err)
	}

	return policyDB, journalDB, nil
}

// ConnectJournalDB connects to the journal database configured on config.
func ConnectJournalDB(ctx context.Context, config *Config) (*journaldb.DB, error) {
	journalURL, err := config.JournalDatabaseURL()
	if err != nil {
		return nil, err
	}

	journalDB, err := journaldb.New(ctx, journalURL)
	if err != nil {
		return nil, fmt.Errorf("connect journal database: %w", err)
	}

	return journalDB, nil
}

// LoadStartupPolicy loads a policy engine from a JSON file when path is
// non-empty, or returns the default policy engine otherwise.
func LoadStartupPolicy(path string) (*policy.Engine, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return policy.NewDefault(), nil
	}

	engine, err := policy.Load(trimmed)
	if err != nil {
		return nil, fmt.Errorf("load policy file %q: %w", trimmed, err)
	}

	return engine, nil
}

// AdapterOptions customizes REST and target adapter construction.
type AdapterOptions struct {
	RESTClient     *http.Client
	SecretResolver adapter.SecretResolver
	DisableEnvAuth bool
}

// NewAdapterRegistry constructs the connector adapter registry with REST,
// filesystem, optional target PostgreSQL, and generic (fallback) adapters. The
// returned cleanup function closes any target PostgreSQL connection pool.
func NewAdapterRegistry(ctx context.Context, cfg policy.Config, targetDatabaseURL string) (*adapter.Registry, func(), error) {
	return NewAdapterRegistryWithOptions(ctx, cfg, targetDatabaseURL, AdapterOptions{})
}

// NewAdapterRegistryWithOptions constructs the connector adapter registry with
// custom REST HTTP transport, secret resolution, and env-auth restrictions.
func NewAdapterRegistryWithOptions(
	ctx context.Context,
	cfg policy.Config,
	targetDatabaseURL string,
	opts AdapterOptions,
) (*adapter.Registry, func(), error) {
	restAdapter := adapter.NewREST(cfg.RESTAdapters, opts.RESTClient)
	if opts.SecretResolver != nil {
		restAdapter = restAdapter.WithSecretResolver(opts.SecretResolver)
	}
	if opts.DisableEnvAuth {
		restAdapter = restAdapter.WithDisableEnvAuth(true)
	}

	adapters := []adapter.ConnectorAdapter{
		restAdapter,
		adapter.NewFilesystem(cfg.Filesystem),
	}

	cleanup := func() {}

	if trimmedTargetURL := strings.TrimSpace(targetDatabaseURL); trimmedTargetURL != "" {
		pgAdapter, err := adapter.NewPostgres(ctx, trimmedTargetURL, cfg.Postgres)
		if err != nil {
			return nil, nil, fmt.Errorf("connect target postgres adapter: %w", err)
		}

		adapters = append(adapters, pgAdapter)
		cleanup = pgAdapter.Close
	}

	adapters = append(adapters, adapter.NewGeneric())

	return adapter.NewRegistry(adapters...), cleanup, nil
}

// LogBuildInfo logs embedded Go toolchain and VCS metadata at debug level.
func LogBuildInfo(ctx context.Context) {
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

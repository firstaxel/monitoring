// Package bootstrap provides shared configuration and dependency wiring for the
// monitoring server and standalone CLI binaries.
package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"strings"
	"time"

	"github.com/firstaxel/monitoring/pkg/adapter"
	journaldb "github.com/firstaxel/monitoring/pkg/db/journal"
	policydb "github.com/firstaxel/monitoring/pkg/db/policy"
	"github.com/firstaxel/monitoring/pkg/log"
	"github.com/firstaxel/monitoring/pkg/policy"
)

// Config holds the environment configuration shared by the server and CLI.
type Config struct {
	LogLevel           slog.Level    `env:"LOG_LEVEL,default=info"`
	LogFormat          log.Format    `env:"LOG_FORMAT,default=auto"`
	DatabaseURL        string        `env:"DATABASE_URL"`
	PolicyDBURL        string        `env:"POLICY_DATABASE_URL"`
	JournalDBURL       string        `env:"JOURNAL_DATABASE_URL"`
	AutoMigrate        bool          `env:"AUTO_MIGRATE,default=false"`
	DefaultTenantID    string        `env:"DEFAULT_TENANT_ID,default=00000000-0000-0000-0000-000000000000"`
	CORSAllowedOrigins string        `env:"CORS_ALLOWED_ORIGINS"`
	TargetDatabaseURL  string        `env:"TARGET_DATABASE_URL"`
	PolicyFile         string        `env:"POLICY_FILE"`
	AgentUndoDBPath    string        `env:"AGENT_UNDO_DB_PATH"`
	AgentUndoServerURL string        `env:"AGENT_UNDO_SERVER_URL"`
	AgentUndoAPIKey    string        `env:"AGENT_UNDO_API_KEY"`
	Port               string        `env:"PORT,default=8080"`
	ReadTimeout        time.Duration `env:"READ_TIMEOUT,default=10s"`
	WriteTimeout       time.Duration `env:"WRITE_TIMEOUT,default=10s"`
	ShutdownTimeout    time.Duration `env:"SHUTDOWN_TIMEOUT,default=10s"`
}

// PolicyDatabaseURL returns the configured policy database connection string,
// falling back to DatabaseURL when POLICY_DATABASE_URL is unset.
func (c *Config) PolicyDatabaseURL() (string, error) {
	if trimmed := strings.TrimSpace(c.PolicyDBURL); trimmed != "" {
		return trimmed, nil
	}

	if trimmed := strings.TrimSpace(c.DatabaseURL); trimmed != "" {
		return trimmed, nil
	}

	return "", errors.New("POLICY_DATABASE_URL or DATABASE_URL is required")
}

// JournalDatabaseURL returns the configured journal database connection string,
// falling back to DatabaseURL when JOURNAL_DATABASE_URL is unset.
func (c *Config) JournalDatabaseURL() (string, error) {
	if trimmed := strings.TrimSpace(c.JournalDBURL); trimmed != "" {
		return trimmed, nil
	}

	if trimmed := strings.TrimSpace(c.DatabaseURL); trimmed != "" {
		return trimmed, nil
	}

	return "", errors.New("JOURNAL_DATABASE_URL or DATABASE_URL is required")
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

// NewAdapterRegistry constructs the connector adapter registry with REST,
// filesystem, optional target PostgreSQL, and generic (fallback) adapters. The
// returned cleanup function closes any target PostgreSQL connection pool.
func NewAdapterRegistry(ctx context.Context, cfg policy.Config, targetDatabaseURL string) (*adapter.Registry, func(), error) {
	adapters := []adapter.ConnectorAdapter{
		adapter.NewREST(cfg.RESTAdapters, nil),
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

// Package main is the entry point for the monitoring application.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/firstaxel/monitoring/gen/journal/v1/journalv1connect"
	"github.com/firstaxel/monitoring/gen/policy/v1/policyv1connect"
	"github.com/firstaxel/monitoring/pkg/adapter"
	journaldb "github.com/firstaxel/monitoring/pkg/db/journal"
	policydb "github.com/firstaxel/monitoring/pkg/db/policy"
	"github.com/firstaxel/monitoring/pkg/env"
	"github.com/firstaxel/monitoring/pkg/handler"
	"github.com/firstaxel/monitoring/pkg/log"
	"github.com/firstaxel/monitoring/pkg/mcp"
	"github.com/firstaxel/monitoring/pkg/middleware"
	"github.com/firstaxel/monitoring/pkg/policy"
	"github.com/firstaxel/monitoring/pkg/service"
)

const (
	// defaultReadHeaderTimeout caps how long the server waits for request
	// headers, limiting slow-header attacks.
	defaultReadHeaderTimeout = 5 * time.Second

	// defaultIdleTimeout caps how long an idle keep-alive connection stays open.
	defaultIdleTimeout = 60 * time.Second

	defaultCLIRunsLimit = 20
	maxSummaryBytes     = 140
)

// Config holds the environment configuration for this process.
type Config struct {
	LogLevel           slog.Level    `env:"LOG_LEVEL,default=info"`
	LogFormat          log.Format    `env:"LOG_FORMAT,default=auto"`
	DatabaseURL        string        `env:"DATABASE_URL"`
	PolicyDatabaseURL  string        `env:"POLICY_DATABASE_URL"`
	JournalDatabaseURL string        `env:"JOURNAL_DATABASE_URL"`
	DefaultTenantID    string        `env:"DEFAULT_TENANT_ID,default=00000000-0000-0000-0000-000000000000"`
	CORSAllowedOrigins string        `env:"CORS_ALLOWED_ORIGINS"`
	TargetDatabaseURL  string        `env:"TARGET_DATABASE_URL"`
	PolicyFile         string        `env:"POLICY_FILE"`
	Port               string        `env:"PORT,default=8080"`
	ReadTimeout        time.Duration `env:"READ_TIMEOUT,default=10s"`
	WriteTimeout       time.Duration `env:"WRITE_TIMEOUT,default=10s"`
	ShutdownTimeout    time.Duration `env:"SHUTDOWN_TIMEOUT,default=10s"`
}

func (c *Config) policyDatabaseURL() string {
	if trimmed := strings.TrimSpace(c.PolicyDatabaseURL); trimmed != "" {
		return trimmed
	}

	return strings.TrimSpace(c.DatabaseURL)
}

func (c *Config) journalDatabaseURL() string {
	if trimmed := strings.TrimSpace(c.JournalDatabaseURL); trimmed != "" {
		return trimmed
	}

	return strings.TrimSpace(c.DatabaseURL)
}

func (c *Config) corsAllowedOrigins() []string {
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

// app holds the dependencies shared by the HTTP/Connect-Go server.
type app struct {
	config     *Config
	policyDB   *policydb.DB
	journalDB  *journaldb.DB
	policySvc  *service.PolicyService
	journalSvc *service.JournalService
}

func main() {
	args := os.Args[1:]
	if usesStderrLogging(args) {
		// Configure stderr logging before loading config or emitting any log
		// line so stdio protocols (proxy) and CLI stdout output stay clean.
		log.ConfigureWriter(os.Stderr, slog.LevelInfo, log.FormatAuto)
	}

	if err := run(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}

		slog.Error("fatal error", slog.Any("error", err))
		os.Exit(1)
	}
}

func usesStderrLogging(args []string) bool {
	if len(args) == 0 {
		return false
	}

	return args[0] != "serve"
}

func parseSubcommand(args []string) (string, []string) {
	if len(args) == 0 {
		return "serve", nil
	}

	return args[0], args[1:]
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, `Usage:
  monitoring [serve]
  monitoring proxy --target "<cmd> <args>" [--dry-run] [--policy <path>] [--client <name>]
  monitoring runs [--limit N] [--offset N] [--tenant <uuid>]
  monitoring inspect <run_id> [--tenant <uuid>]
  monitoring rollback <run_id> [--to-seq N] [--tenant <uuid>] [--policy <path>]`)
}

// run dispatches the requested CLI subcommand with signal-aware cancellation.
// A second signal during shutdown terminates the process immediately.
func run(args []string) error {
	subcmd, subArgs := parseSubcommand(args)

	switch subcmd {
	case "help", "-h", "--help":
		printUsage(os.Stderr)

		return nil
	case "serve", "proxy", "runs", "inspect", "rollback":
	default:
		printUsage(os.Stderr)

		return fmt.Errorf("unknown subcommand %q", subcmd)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Once shutdown begins, a second signal terminates the process.
	context.AfterFunc(ctx, stop)

	config, err := env.New[Config]()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	if subcmd == "serve" {
		log.Configure(config.LogLevel, config.LogFormat)
	} else {
		log.ConfigureWriter(os.Stderr, config.LogLevel, config.LogFormat)
	}

	logBuildInfo(ctx)

	switch subcmd {
	case "serve":
		return runServe(ctx, config, subArgs)
	case "proxy":
		return runProxy(ctx, config, subArgs)
	case "runs":
		return runListRuns(ctx, config, subArgs)
	case "inspect":
		return runInspect(ctx, config, subArgs)
	case "rollback":
		return runRollback(ctx, config, subArgs)
	default:
		return fmt.Errorf("unknown subcommand %q", subcmd)
	}
}

func runServe(ctx context.Context, config *Config, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	if err := fs.Parse(args); err != nil {
		return err
	}

	if fs.NArg() > 0 {
		return fmt.Errorf("serve takes no positional arguments, got %q", strings.Join(fs.Args(), " "))
	}

	policyDB, journalDB, err := connectDualDBs(ctx, config)
	if err != nil {
		return err
	}
	defer policyDB.Close()
	defer journalDB.Close()

	startupEngine, err := loadStartupPolicy(config.PolicyFile)
	if err != nil {
		return err
	}

	registry, closeAdapters, err := buildAdapterRegistry(ctx, startupEngine.Config(), config.TargetDatabaseURL)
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

func runProxy(ctx context.Context, config *Config, args []string) error {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var (
		target     string
		dryRun     bool
		policyPath string
		clientName string
	)

	fs.StringVar(&target, "target", "", `target MCP server command (e.g. "npx -y @modelcontextprotocol/server-filesystem /tmp")`)
	fs.BoolVar(&dryRun, "dry-run", false, "intercept and snapshot reversible tool calls without forwarding them")
	fs.StringVar(&policyPath, "policy", "", "path to JSON policy configuration file (overrides POLICY_FILE)")
	fs.StringVar(&clientName, "client", "", "override MCP client name recorded on the run")

	if err := fs.Parse(args); err != nil {
		return err
	}

	targetCmd := strings.TrimSpace(target)
	var targetArgs []string

	if targetCmd == "" {
		if fs.NArg() == 0 {
			return errors.New(`proxy requires --target "<cmd> <args>" or target command arguments after --`)
		}

		targetCmd = fs.Arg(0)
		targetArgs = fs.Args()[1:]
	} else if fs.NArg() > 0 {
		targetArgs = fs.Args()
	}

	policyDB, journalDB, err := connectDualDBs(ctx, config)
	if err != nil {
		return err
	}
	defer policyDB.Close()
	defer journalDB.Close()

	effectivePolicyPath := strings.TrimSpace(policyPath)
	if effectivePolicyPath == "" {
		effectivePolicyPath = config.PolicyFile
	}

	startupEngine, err := loadStartupPolicy(effectivePolicyPath)
	if err != nil {
		return err
	}

	registry, closeAdapters, err := buildAdapterRegistry(ctx, startupEngine.Config(), config.TargetDatabaseURL)
	if err != nil {
		return err
	}
	defer closeAdapters()

	policySvc := service.NewPolicyService(policyDB, startupEngine, registry)
	journalSvc := service.NewJournalService(journalDB, policySvc, registry)

	proxy := mcp.NewProxy(journalSvc, mcp.ProxyConfig{
		TenantID:      config.DefaultTenantID,
		ClientName:    clientName,
		TargetCommand: targetCmd,
		TargetArgs:    targetArgs,
		DryRun:        dryRun,
		Stdin:         os.Stdin,
		Stdout:        os.Stdout,
		Stderr:        os.Stderr,
	})

	if err := proxy.Run(ctx); err != nil {
		if ctx.Err() != nil && errors.Is(err, context.Canceled) {
			slog.InfoContext(ctx, "mcp proxy stopped", slog.Any("cause", context.Cause(ctx)))

			return nil
		}

		return err
	}

	return nil
}

func runListRuns(ctx context.Context, config *Config, args []string) error {
	fs := flag.NewFlagSet("runs", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var (
		limit    int
		offset   int
		tenantID string
	)

	fs.IntVar(&limit, "limit", defaultCLIRunsLimit, "maximum number of runs to display")
	fs.IntVar(&offset, "offset", 0, "pagination offset")
	fs.StringVar(&tenantID, "tenant", config.DefaultTenantID, "tenant UUID")

	reordered := reorderFlagsFirst(args, map[string]bool{
		"limit":  true,
		"offset": true,
		"tenant": true,
	})

	if err := fs.Parse(reordered); err != nil {
		return err
	}

	if fs.NArg() > 0 {
		return fmt.Errorf("runs takes no positional arguments, got %q", strings.Join(fs.Args(), " "))
	}

	journalDB, err := connectJournalDB(ctx, config)
	if err != nil {
		return err
	}
	defer journalDB.Close()

	journalSvc := service.NewJournalService(journalDB, nil, nil)

	runs, err := journalSvc.ListRuns(ctx, tenantID, int32(limit), int32(offset))
	if err != nil {
		return fmt.Errorf("list runs: %w", err)
	}

	if len(runs) == 0 {
		_, _ = fmt.Fprintln(os.Stdout, "No runs found.")

		return nil
	}

	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "RUN ID\tSTATUS\tCLIENT\tDRY RUN\tACTIONS\tREVERSIBLE\tBLOCKED\tROLLED BACK\tCREATED AT\tTARGET")

	for _, r := range runs {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%t\t%d\t%d\t%d\t%d\t%s\t%s\n",
			r.ID,
			r.Status,
			r.ClientName,
			r.DryRun,
			r.TotalActions,
			r.ReversibleActions,
			r.BlockedActions,
			r.RolledBackActions,
			formatTime(r.CreatedAt),
			truncateText(r.TargetCommand, 60),
		)
	}

	return tw.Flush()
}

func runInspect(ctx context.Context, config *Config, args []string) error {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var tenantID string

	fs.StringVar(&tenantID, "tenant", config.DefaultTenantID, "tenant UUID")

	reordered := reorderFlagsFirst(args, map[string]bool{
		"tenant": true,
	})

	if err := fs.Parse(reordered); err != nil {
		return err
	}

	if fs.NArg() != 1 {
		return errors.New("usage: monitoring inspect <run_id> [--tenant <uuid>]")
	}

	runID := strings.TrimSpace(fs.Arg(0))

	journalDB, err := connectJournalDB(ctx, config)
	if err != nil {
		return err
	}
	defer journalDB.Close()

	journalSvc := service.NewJournalService(journalDB, nil, nil)

	run, err := journalSvc.GetRun(ctx, tenantID, runID)
	if err != nil {
		return fmt.Errorf("get run: %w", err)
	}

	actions, err := journalSvc.ListActions(ctx, tenantID, runID)
	if err != nil {
		return fmt.Errorf("list actions: %w", err)
	}

	_, _ = fmt.Fprintf(os.Stdout, "Run:        %s\n", run.ID)
	_, _ = fmt.Fprintf(os.Stdout, "Tenant:     %s\n", run.TenantID)
	_, _ = fmt.Fprintf(os.Stdout, "Status:     %s\n", run.Status)
	_, _ = fmt.Fprintf(os.Stdout, "Client:     %s\n", run.ClientName)
	_, _ = fmt.Fprintf(os.Stdout, "Target:     %s\n", run.TargetCommand)
	_, _ = fmt.Fprintf(os.Stdout, "Dry Run:    %t\n", run.DryRun)
	_, _ = fmt.Fprintf(os.Stdout, "Created At: %s\n", formatTime(run.CreatedAt))
	_, _ = fmt.Fprintf(os.Stdout, "Actions:    total=%d reversible=%d blocked=%d rolled_back=%d\n",
		run.TotalActions,
		run.ReversibleActions,
		run.BlockedActions,
		run.RolledBackActions,
	)

	if len(actions) == 0 {
		_, _ = fmt.Fprintln(os.Stdout, "\nNo actions recorded.")

		return nil
	}

	_, _ = fmt.Fprintln(os.Stdout, "\nActions:")

	for _, a := range actions {
		_, _ = fmt.Fprintf(os.Stdout, "\n#%d  %s  [%s | %s | adapter=%s]\n",
			a.SeqNum,
			a.ToolName,
			a.Classification,
			a.Status,
			a.AdapterName,
		)
		_, _ = fmt.Fprintf(os.Stdout, "    id:           %s\n", a.ID)
		_, _ = fmt.Fprintf(os.Stdout, "    created_at:   %s\n", formatTime(a.CreatedAt))

		if a.RolledBackAt != nil && !a.RolledBackAt.IsZero() {
			_, _ = fmt.Fprintf(os.Stdout, "    rolled_back:  %s\n", formatTime(*a.RolledBackAt))
		}

		if a.ErrorMessage != nil && strings.TrimSpace(*a.ErrorMessage) != "" {
			_, _ = fmt.Fprintf(os.Stdout, "    error:        %s\n", *a.ErrorMessage)
		}

		_, _ = fmt.Fprintf(os.Stdout, "    arguments:    %s\n", summarizeJSON(a.ArgumentsJSON))
		_, _ = fmt.Fprintf(os.Stdout, "    before_state: %s\n", summarizeJSON(a.BeforeStateJSON))
		_, _ = fmt.Fprintf(os.Stdout, "    after_state:  %s\n", summarizeJSON(a.AfterStateJSON))
		_, _ = fmt.Fprintf(os.Stdout, "    inverse_plan: %s\n", summarizeJSON(a.InversePlanJSON))
	}

	return nil
}

func runRollback(ctx context.Context, config *Config, args []string) error {
	fs := flag.NewFlagSet("rollback", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var (
		toSeq      int
		tenantID   string
		policyPath string
	)

	fs.IntVar(&toSeq, "to-seq", 0, "roll back actions strictly after this sequence number")
	fs.StringVar(&tenantID, "tenant", config.DefaultTenantID, "tenant UUID")
	fs.StringVar(&policyPath, "policy", "", "path to JSON policy configuration file (overrides POLICY_FILE)")

	reordered := reorderFlagsFirst(args, map[string]bool{
		"to-seq": true,
		"tenant": true,
		"policy": true,
	})

	if err := fs.Parse(reordered); err != nil {
		return err
	}

	if fs.NArg() != 1 {
		return errors.New("usage: monitoring rollback <run_id> [--to-seq N] [--tenant <uuid>] [--policy <path>]")
	}

	toSeqSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "to-seq" {
			toSeqSet = true
		}
	})

	runID := strings.TrimSpace(fs.Arg(0))

	journalDB, err := connectJournalDB(ctx, config)
	if err != nil {
		return err
	}
	defer journalDB.Close()

	effectivePolicyPath := strings.TrimSpace(policyPath)
	if effectivePolicyPath == "" {
		effectivePolicyPath = config.PolicyFile
	}

	startupEngine, err := loadStartupPolicy(effectivePolicyPath)
	if err != nil {
		return err
	}

	adapterCfg := startupEngine.Config()

	// If no explicit --policy file was supplied and policy_db is configured,
	// prefer the tenant's active stored policy so adapter roots/routes match.
	if strings.TrimSpace(policyPath) == "" && config.policyDatabaseURL() != "" {
		policyDB, policyErr := policydb.New(ctx, config.policyDatabaseURL())
		if policyErr != nil {
			slog.WarnContext(ctx, "could not connect to policy database for rollback; using startup policy",
				slog.Any("error", policyErr),
			)
		} else {
			defer policyDB.Close()

			policySvc := service.NewPolicyService(policyDB, startupEngine, nil)
			if activeEngine, activeErr := policySvc.ActiveEngine(ctx, tenantID); activeErr == nil && activeEngine != nil {
				adapterCfg = activeEngine.Config()
			} else if activeErr != nil {
				slog.WarnContext(ctx, "could not load tenant policy for rollback; using startup policy",
					slog.String("tenant_id", tenantID),
					slog.Any("error", activeErr),
				)
			}
		}
	}

	registry, closeAdapters, err := buildAdapterRegistry(ctx, adapterCfg, config.TargetDatabaseURL)
	if err != nil {
		return err
	}
	defer closeAdapters()

	journalSvc := service.NewJournalService(journalDB, nil, registry)

	var result service.RollbackResult
	if toSeqSet {
		result, err = journalSvc.RollbackToSeq(ctx, tenantID, runID, int32(toSeq))
	} else {
		result, err = journalSvc.RollbackRun(ctx, tenantID, runID)
	}
	if err != nil {
		return fmt.Errorf("rollback run: %w", err)
	}

	_, _ = fmt.Fprintf(os.Stdout, "Run:         %s\n", result.RunID)
	_, _ = fmt.Fprintf(os.Stdout, "Run Status:  %s\n", result.RunStatus)
	_, _ = fmt.Fprintf(os.Stdout, "Rolled Back: %d\n", result.RolledBackCount)
	_, _ = fmt.Fprintf(os.Stdout, "Skipped:     %d\n", result.SkippedCount)

	if len(result.Steps) == 0 {
		_, _ = fmt.Fprintln(os.Stdout, "\nNo actions required rollback.")
	} else {
		_, _ = fmt.Fprintln(os.Stdout)

		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		_, _ = fmt.Fprintln(tw, "SEQ\tACTION ID\tTOOL\tADAPTER\tSTATUS\tERROR")

		for _, step := range result.Steps {
			errText := ""
			if step.ErrorMessage != nil {
				errText = *step.ErrorMessage
			}

			_, _ = fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\n",
				step.SeqNum,
				step.ActionID,
				step.ToolName,
				step.AdapterName,
				step.Status,
				errText,
			)
		}

		if flushErr := tw.Flush(); flushErr != nil {
			return flushErr
		}
	}

	if result.ErrorMessage != nil && strings.TrimSpace(*result.ErrorMessage) != "" {
		return fmt.Errorf("rollback failed: %s", *result.ErrorMessage)
	}

	return nil
}

func connectDualDBs(ctx context.Context, config *Config) (*policydb.DB, *journaldb.DB, error) {
	policyURL := config.policyDatabaseURL()
	if policyURL == "" {
		return nil, nil, errors.New("POLICY_DATABASE_URL or DATABASE_URL is required")
	}

	journalURL := config.journalDatabaseURL()
	if journalURL == "" {
		return nil, nil, errors.New("JOURNAL_DATABASE_URL or DATABASE_URL is required")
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

func connectJournalDB(ctx context.Context, config *Config) (*journaldb.DB, error) {
	journalURL := config.journalDatabaseURL()
	if journalURL == "" {
		return nil, errors.New("JOURNAL_DATABASE_URL or DATABASE_URL is required")
	}

	journalDB, err := journaldb.New(ctx, journalURL)
	if err != nil {
		return nil, fmt.Errorf("connect journal database: %w", err)
	}

	return journalDB, nil
}

func loadStartupPolicy(policyPath string) (*policy.Engine, error) {
	trimmed := strings.TrimSpace(policyPath)
	if trimmed == "" {
		return policy.NewDefault(), nil
	}

	engine, err := policy.Load(trimmed)
	if err != nil {
		return nil, fmt.Errorf("load policy file %q: %w", trimmed, err)
	}

	return engine, nil
}

func buildAdapterRegistry(ctx context.Context, cfg policy.Config, targetDatabaseURL string) (*adapter.Registry, func(), error) {
	adapters := []adapter.ConnectorAdapter{
		adapter.NewFilesystem(cfg.Filesystem),
		adapter.NewREST(cfg.RESTAdapters, nil),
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

// reorderFlagsFirst moves recognized flags ahead of positional arguments so
// Go's flag.FlagSet accepts flags in either position (e.g. "rollback <id> --to-seq 3"
// and "rollback --to-seq 3 <id>"). Arguments after "--" are left untouched.
func reorderFlagsFirst(args []string, valueFlags map[string]bool) []string {
	flags := make([]string, 0, len(args))
	positionals := make([]string, 0, len(args))

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positionals = append(positionals, args[i:]...)

			break
		}

		if strings.HasPrefix(arg, "-") && arg != "-" {
			flags = append(flags, arg)

			if !strings.Contains(arg, "=") {
				name := strings.TrimLeft(arg, "-")
				if valueFlags[name] && i+1 < len(args) {
					i++
					flags = append(flags, args[i])
				}
			}

			continue
		}

		positionals = append(positionals, arg)
	}

	return append(flags, positionals...)
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}

	return t.UTC().Format(time.RFC3339)
}

func summarizeJSON(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "(none)"
	}

	var compact bytes.Buffer
	if err := json.Compact(&compact, trimmed); err == nil {
		return truncateText(compact.String(), maxSummaryBytes)
	}

	return truncateText(string(trimmed), maxSummaryBytes)
}

func truncateText(s string, maxLen int) string {
	if maxLen <= 0 || len(s) <= maxLen {
		return s
	}

	if maxLen <= 3 {
		return s[:maxLen]
	}

	return s[:maxLen-3] + "..."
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
	router.Use(handler.CORS(a.config.corsAllowedOrigins()))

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

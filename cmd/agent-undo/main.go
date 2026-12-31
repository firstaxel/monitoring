// Package main is the entry point for the standalone agent-undo CLI binary.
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
	"math"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/firstaxel/monitoring/pkg/bootstrap"
	policydb "github.com/firstaxel/monitoring/pkg/db/policy"
	"github.com/firstaxel/monitoring/pkg/env"
	"github.com/firstaxel/monitoring/pkg/log"
	"github.com/firstaxel/monitoring/pkg/mcp"
	"github.com/firstaxel/monitoring/pkg/service"
)

const (
	defaultCLIRunsLimit = 20
	maxSummaryRunes     = 140
)

func main() {
	// Configure stderr logging before loading config or emitting any log line
	// so os.Stdout stays strictly reserved for MCP JSON-RPC frames and CLI output.
	log.ConfigureWriter(os.Stderr, slog.LevelInfo, log.FormatAuto)

	if err := run(programName(), os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}

		slog.Error("fatal error", slog.Any("error", err))
		os.Exit(1)
	}
}

func programName() string {
	if len(os.Args) == 0 || strings.TrimSpace(os.Args[0]) == "" {
		return "agent-undo"
	}

	return filepath.Base(os.Args[0])
}

func printUsage(w io.Writer, prog string) {
	_, _ = fmt.Fprintf(w, `Usage:
  %s proxy --target "<cmd> <args>" [--dry-run] [--policy <path>] [--client <name>]
  %s runs [--limit N] [--offset N] [--tenant <uuid>]
  %s inspect <run_id> [--tenant <uuid>]
  %s rollback <run_id> [--to-seq N] [--tenant <uuid>] [--policy <path>]
`, prog, prog, prog, prog)
}

// run dispatches the requested CLI subcommand with signal-aware cancellation.
// A second signal during shutdown terminates the process immediately.
func run(prog string, args []string) error {
	if len(args) == 0 {
		printUsage(os.Stderr, prog)

		return nil
	}

	subcmd, subArgs := args[0], args[1:]

	switch subcmd {
	case "help", "-h", "--help":
		printUsage(os.Stderr, prog)

		return nil
	case "proxy", "runs", "inspect", "rollback":
	default:
		printUsage(os.Stderr, prog)

		return fmt.Errorf("unknown subcommand %q", subcmd)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Once shutdown begins, a second signal terminates the process.
	context.AfterFunc(ctx, stop)

	config, err := env.New[bootstrap.Config]()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	log.ConfigureWriter(os.Stderr, config.LogLevel, config.LogFormat)
	bootstrap.LogBuildInfo(ctx)

	switch subcmd {
	case "proxy":
		return runProxy(ctx, config, subArgs)
	case "runs":
		return runListRuns(ctx, config, subArgs)
	case "inspect":
		return runInspect(ctx, prog, config, subArgs)
	case "rollback":
		return runRollback(ctx, prog, config, subArgs)
	default:
		return fmt.Errorf("unknown subcommand %q", subcmd)
	}
}

func runProxy(ctx context.Context, config *bootstrap.Config, args []string) error {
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
		return fmt.Errorf("proxy cannot combine --target with extra positional arguments %q", strings.Join(fs.Args(), " "))
	}

	policyDB, journalDB, err := bootstrap.ConnectDualDBs(ctx, config)
	if err != nil {
		return err
	}
	defer policyDB.Close()
	defer journalDB.Close()

	effectivePolicyPath := strings.TrimSpace(policyPath)
	if effectivePolicyPath == "" {
		effectivePolicyPath = config.PolicyFile
	}

	startupEngine, err := bootstrap.LoadStartupPolicy(effectivePolicyPath)
	if err != nil {
		return err
	}

	registry, closeAdapters, err := bootstrap.NewAdapterRegistry(ctx, startupEngine.Config(), config.TargetDatabaseURL)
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

func runListRuns(ctx context.Context, config *bootstrap.Config, args []string) error {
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

	limit32, err := parseNonNegativeInt32Flag("limit", limit)
	if err != nil {
		return err
	}

	offset32, err := parseNonNegativeInt32Flag("offset", offset)
	if err != nil {
		return err
	}

	journalDB, err := bootstrap.ConnectJournalDB(ctx, config)
	if err != nil {
		return err
	}
	defer journalDB.Close()

	journalSvc := service.NewJournalService(journalDB, nil, nil)

	runs, err := journalSvc.ListRuns(ctx, tenantID, limit32, offset32)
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

func runInspect(ctx context.Context, prog string, config *bootstrap.Config, args []string) error {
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
		return fmt.Errorf("usage: %s inspect <run_id> [--tenant <uuid>]", prog)
	}

	runID := strings.TrimSpace(fs.Arg(0))

	journalDB, err := bootstrap.ConnectJournalDB(ctx, config)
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

func runRollback(ctx context.Context, prog string, config *bootstrap.Config, args []string) error {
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
		return fmt.Errorf("usage: %s rollback <run_id> [--to-seq N] [--tenant <uuid>] [--policy <path>]", prog)
	}

	toSeqSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "to-seq" {
			toSeqSet = true
		}
	})

	var toSeq32 int32
	if toSeqSet {
		var parseErr error
		toSeq32, parseErr = parseNonNegativeInt32Flag("to-seq", toSeq)
		if parseErr != nil {
			return parseErr
		}
	}

	runID := strings.TrimSpace(fs.Arg(0))

	journalDB, err := bootstrap.ConnectJournalDB(ctx, config)
	if err != nil {
		return err
	}
	defer journalDB.Close()

	effectivePolicyPath := strings.TrimSpace(policyPath)
	if effectivePolicyPath == "" {
		effectivePolicyPath = config.PolicyFile
	}

	startupEngine, err := bootstrap.LoadStartupPolicy(effectivePolicyPath)
	if err != nil {
		return err
	}

	adapterCfg := startupEngine.Config()

	// If no explicit --policy file was supplied and policy_db is configured,
	// prefer the tenant's active stored policy so adapter roots/routes match.
	if policyURL, urlErr := config.PolicyDatabaseURL(); strings.TrimSpace(policyPath) == "" && urlErr == nil {
		policyDB, policyErr := policydb.New(ctx, policyURL)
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

	registry, closeAdapters, err := bootstrap.NewAdapterRegistry(ctx, adapterCfg, config.TargetDatabaseURL)
	if err != nil {
		return err
	}
	defer closeAdapters()

	journalSvc := service.NewJournalService(journalDB, nil, registry)

	var result service.RollbackResult
	if toSeqSet {
		result, err = journalSvc.RollbackToSeq(ctx, tenantID, runID, toSeq32)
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
		return truncateText(compact.String(), maxSummaryRunes)
	}

	return truncateText(string(trimmed), maxSummaryRunes)
}

func parseNonNegativeInt32Flag(name string, value int) (int32, error) {
	if value < 0 || value > math.MaxInt32 {
		return 0, fmt.Errorf("--%s must be between 0 and %d", name, math.MaxInt32)
	}

	return int32(value), nil
}

func truncateText(s string, maxLen int) string {
	if maxLen <= 0 {
		return s
	}

	runes := []rune(s)
	if len(runes) <= maxLen {
		return s
	}

	if maxLen <= 3 {
		return string(runes[:maxLen])
	}

	return string(runes[:maxLen-3]) + "..."
}

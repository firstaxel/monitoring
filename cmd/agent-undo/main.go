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
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"connectrpc.com/connect"

	authv1 "github.com/firstaxel/monitoring/gen/auth/v1"
	"github.com/firstaxel/monitoring/gen/auth/v1/authv1connect"
	ingestv1 "github.com/firstaxel/monitoring/gen/ingest/v1"
	"github.com/firstaxel/monitoring/gen/ingest/v1/ingestv1connect"
	journalv1 "github.com/firstaxel/monitoring/gen/journal/v1"
	"github.com/firstaxel/monitoring/gen/journal/v1/journalv1connect"
	"github.com/firstaxel/monitoring/pkg/adapter"
	"github.com/firstaxel/monitoring/pkg/bootstrap"
	"github.com/firstaxel/monitoring/pkg/cliconfig"
	policydb "github.com/firstaxel/monitoring/pkg/db/policy"
	"github.com/firstaxel/monitoring/pkg/db/sqlite"
	"github.com/firstaxel/monitoring/pkg/env"
	"github.com/firstaxel/monitoring/pkg/log"
	"github.com/firstaxel/monitoring/pkg/mcp"
	"github.com/firstaxel/monitoring/pkg/middleware"
	"github.com/firstaxel/monitoring/pkg/policy"
	"github.com/firstaxel/monitoring/pkg/service"
)

const (
	defaultCLIRunsLimit       = 20
	maxSummaryRunes           = 140
	defaultInitPolicyPath     = "./policy.json"
	defaultRemoteRPCTimeout   = 30 * time.Second
	remoteCleanupTimeout      = 5 * time.Second
	defaultDevicePollInterval = 5 * time.Second
	minDevicePollInterval     = time.Second
	defaultDevicePollTTL      = 10 * time.Minute
	maxDeviceClientNameRunes  = 128
)

type backendMode string

const (
	backendRemote   backendMode = "remote"
	backendPostgres backendMode = "postgres"
	backendSQLite   backendMode = "sqlite"
)

type backendSource string

const (
	backendSourceLocalFlag backendSource = "flag (--local)"
	backendSourceDBFlag    backendSource = "flag (--db)"
	backendSourceFlag      backendSource = "flag (--server)"
	backendSourceEnv       backendSource = "env (AGENT_UNDO_SERVER_URL)"
	backendSourceConfig    backendSource = "config"
	backendSourcePostgres  backendSource = "env (DATABASE_URL)"
	backendSourceDefault   backendSource = "default"
)

type resolvedBackend struct {
	mode       backendMode
	source     backendSource
	serverURL  string
	apiKey     string
	keyPrefix  string
	orgID      string
	sqlitePath string
	configPath string
}

// Build metadata injected at release time via GoReleaser ldflags.
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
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
  %s init [--policy <path>]
  %s login [--server <url>] [--api-key <key>] [--name <label>]
  %s logout
  %s whoami [--local] [--db <path>] [--server <url>] [--api-key <key>] [--tenant <uuid>]
  %s proxy --target "<cmd> <args>" [--dry-run] [--policy <path>] [--client <name>] [--local] [--db <path>] [--server <url>] [--api-key <key>]
  %s runs [--limit N] [--offset N] [--tenant <uuid>] [--local] [--db <path>] [--server <url>] [--api-key <key>]
  %s inspect <run_id> [--tenant <uuid>] [--local] [--db <path>] [--server <url>] [--api-key <key>]
  %s rollback <run_id> [--to-seq N] [--tenant <uuid>] [--policy <path>] [--local] [--db <path>] [--server <url>] [--api-key <key>]
  %s version
`, prog, prog, prog, prog, prog, prog, prog, prog, prog)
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
	case "version", "-v", "--version":
		_, _ = fmt.Fprintf(os.Stdout, "%s %s (commit %s, built %s)\n", prog, version, commit, date)

		return nil
	case "init":
		return runInit(subArgs)
	case "logout":
		return runLogout(subArgs)
	case "login", "whoami", "proxy", "runs", "inspect", "rollback":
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
	case "login":
		return runLogin(ctx, config, subArgs)
	case "whoami":
		return runWhoami(config, subArgs)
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

func runInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var policyPath string

	fs.StringVar(&policyPath, "policy", defaultInitPolicyPath, "path to write starter fail-closed policy JSON")

	reordered := reorderFlagsFirst(args, map[string]bool{
		"policy": true,
	})

	if err := fs.Parse(reordered); err != nil {
		return err
	}

	if fs.NArg() > 0 {
		return fmt.Errorf("init takes no positional arguments, got %q", strings.Join(fs.Args(), " "))
	}

	trimmedPolicyPath := strings.TrimSpace(policyPath)
	if trimmedPolicyPath == "" {
		return errors.New("init requires a non-empty --policy path")
	}

	targetPath, err := expandHomePath(trimmedPolicyPath)
	if err != nil {
		return err
	}

	starterBytes, err := starterPolicyJSON()
	if err != nil {
		return err
	}

	created, err := writePolicyIfAbsent(targetPath, starterBytes)
	if err != nil {
		return err
	}

	if created {
		_, _ = fmt.Fprintf(os.Stdout, "Created starter fail-closed policy at %s.\n\n", targetPath)
	} else {
		_, _ = fmt.Fprintf(os.Stdout, "Policy file already exists at %s (leaving untouched).\n\n", targetPath)
	}

	return printMCPConfigSnippets(os.Stdout, targetPath)
}

func starterPolicyJSON() ([]byte, error) {
	cfg := policy.Config{
		DefaultClassification: policy.Irreversible,
		Rules: []policy.Rule{
			{
				Pattern:        "get_*",
				Classification: policy.ReadOnly,
				Reason:         "read-only lookup",
			},
			{
				Pattern:        "list_*",
				Classification: policy.ReadOnly,
				Reason:         "read-only listing",
			},
			{
				Pattern:        "read_*",
				Classification: policy.ReadOnly,
				Reason:         "read-only file or resource access",
			},
			{
				Pattern:        "write_file",
				Classification: policy.Reversible,
				Reason:         "file contents are snapshotted before write",
			},
			{
				Pattern:        "edit_file",
				Classification: policy.Reversible,
				Reason:         "file contents are snapshotted before edit",
			},
			{
				Pattern:        "delete_file",
				Classification: policy.Reversible,
				Reason:         "file contents are snapshotted before delete",
			},
			{
				Pattern:        "move_file",
				Classification: policy.Reversible,
				Reason:         "source and destination paths are snapshotted before move",
			},
		},
		Filesystem: policy.FilesystemConfig{
			Enabled:      true,
			AllowedRoots: []string{"."},
			ToolPatterns: []string{"write_file", "edit_file", "delete_file", "move_file", "read_file"},
		},
	}

	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal starter policy: %w", err)
	}

	data = append(data, '\n')

	if _, err := policy.Parse(data); err != nil {
		return nil, fmt.Errorf("validate starter policy: %w", err)
	}

	return data, nil
}

func writePolicyIfAbsent(targetPath string, content []byte) (bool, error) {
	if info, err := os.Stat(targetPath); err == nil {
		if info.IsDir() {
			return false, fmt.Errorf("policy path %q is a directory", targetPath)
		}

		return false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("check policy file %q: %w", targetPath, err)
	}

	dir := filepath.Dir(targetPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return false, fmt.Errorf("create policy directory %q: %w", dir, err)
		}
	}

	f, err := os.OpenFile(targetPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o644)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return false, nil
		}

		return false, fmt.Errorf("create policy file %q: %w", targetPath, err)
	}

	if _, writeErr := f.Write(content); writeErr != nil {
		_ = f.Close()

		return false, fmt.Errorf("write policy file %q: %w", targetPath, writeErr)
	}

	if closeErr := f.Close(); closeErr != nil {
		return false, fmt.Errorf("close policy file %q: %w", targetPath, closeErr)
	}

	return true, nil
}

func printMCPConfigSnippets(w io.Writer, policyPath string) error {
	resolvedPolicyPath := policyPath
	if abs, err := filepath.Abs(policyPath); err == nil {
		resolvedPolicyPath = abs
	}

	workspaceDir := filepath.Dir(resolvedPolicyPath)

	type mcpServerEntry struct {
		Command string   `json:"command"`
		Args    []string `json:"args"`
	}

	type mcpConfigDoc struct {
		MCPServers map[string]mcpServerEntry `json:"mcpServers"`
	}

	clients := []struct {
		label        string
		configHint   string
		clientName   string
		policyArg    string
		workspaceArg string
	}{
		{
			label:        "Claude Code",
			configHint:   ".mcp.json (project root)",
			clientName:   "claude-code",
			policyArg:    policyPath,
			workspaceArg: ".",
		},
		{
			label:        "Claude Desktop",
			configHint:   "claude_desktop_config.json",
			clientName:   "claude-desktop",
			policyArg:    resolvedPolicyPath,
			workspaceArg: workspaceDir,
		},
		{
			label:        "Cursor",
			configHint:   ".cursor/mcp.json",
			clientName:   "cursor",
			policyArg:    resolvedPolicyPath,
			workspaceArg: workspaceDir,
		},
	}

	for i, c := range clients {
		doc := mcpConfigDoc{
			MCPServers: map[string]mcpServerEntry{
				"filesystem": {
					Command: "agent-undo",
					Args: []string{
						"proxy",
						"--client", c.clientName,
						"--policy", c.policyArg,
						"--",
						"npx", "-y", "@modelcontextprotocol/server-filesystem", c.workspaceArg,
					},
				},
			},
		}

		encoded, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			return fmt.Errorf("encode %s MCP config: %w", c.label, err)
		}

		if i > 0 {
			_, _ = fmt.Fprintln(w)
		}

		_, _ = fmt.Fprintf(w, "%s (%s):\n%s\n", c.label, c.configHint, encoded)
	}

	_, _ = fmt.Fprintf(
		w,
		"\nNote: GUI MCP clients (Claude Desktop, Cursor) do not inherit a project working directory.\nReplace \".\" in %s (filesystem.allowed_roots) with your absolute workspace directory (e.g. %q).\n",
		resolvedPolicyPath,
		workspaceDir,
	)

	return nil
}

func runLogin(ctx context.Context, config *bootstrap.Config, args []string) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var (
		serverFlag string
		apiKeyFlag string
		nameFlag   string
	)

	fs.StringVar(&serverFlag, "server", "", "remote gateway base URL (overrides AGENT_UNDO_SERVER_URL)")
	fs.StringVar(&apiKeyFlag, "api-key", "", "authenticate directly with a scoped au_live_... API key")
	fs.StringVar(&nameFlag, "name", "", "display label for this CLI session in device-code login")

	reordered := reorderFlagsFirst(args, map[string]bool{
		"server":  true,
		"api-key": true,
		"name":    true,
	})
	if err := fs.Parse(reordered); err != nil {
		return err
	}

	if fs.NArg() > 0 {
		return fmt.Errorf("login takes no positional arguments, got %q", strings.Join(fs.Args(), " "))
	}

	cfgPath, err := cliconfig.Path()
	if err != nil {
		return err
	}

	savedCfg, hasSaved, err := cliconfig.LoadFrom(cfgPath)
	if err != nil {
		slog.WarnContext(ctx, "could not load existing cli credentials", slog.Any("error", err))
	}

	rawServer := strings.TrimSpace(serverFlag)
	if rawServer == "" {
		rawServer = strings.TrimSpace(config.AgentUndoServerURL)
	}
	if rawServer == "" && hasSaved {
		rawServer = savedCfg.ServerURL
	}
	if rawServer == "" {
		return errors.New("login requires --server <url> (or AGENT_UNDO_SERVER_URL)")
	}

	serverURL, err := validateServerURL(rawServer)
	if err != nil {
		return err
	}

	if flagWasSet(fs, "api-key") || strings.TrimSpace(apiKeyFlag) != "" {
		apiKey := strings.TrimSpace(apiKeyFlag)
		if !isValidAPIKeyFormat(apiKey) {
			return errors.New("invalid --api-key format (expected au_live_... token with no whitespace)")
		}

		if err := verifyRemoteAPIKey(ctx, serverURL, apiKey); err != nil {
			return err
		}

		keyPrefix := cliconfig.DeriveKeyPrefix(apiKey)
		if err := cliconfig.SaveTo(cfgPath, cliconfig.Config{
			ServerURL: serverURL,
			APIKey:    apiKey,
			KeyPrefix: keyPrefix,
		}); err != nil {
			return err
		}

		_, _ = fmt.Fprintf(os.Stdout, "Logged in to %s\nKey:    %s\nConfig: %s\n",
			serverURL,
			cliconfig.MaskKey(keyPrefix, apiKey),
			cfgPath,
		)

		return nil
	}

	clientName := strings.TrimSpace(nameFlag)
	if clientName == "" {
		clientName = defaultCLIClientName()
	}

	authClient := authv1connect.NewAuthServiceClient(remoteHTTPClient(), serverURL)
	startResp, err := authClient.StartDeviceAuth(ctx, connect.NewRequest(&authv1.StartDeviceAuthRequest{
		ClientName: optionalNonEmptyString(clientName),
	}))
	if err != nil {
		return fmt.Errorf("start device authorization: %w", err)
	}

	deviceCode := strings.TrimSpace(startResp.Msg.GetDeviceCode())
	userCode := strings.TrimSpace(startResp.Msg.GetUserCode())
	verifyURL := strings.TrimSpace(startResp.Msg.GetVerificationUriComplete())
	if verifyURL == "" {
		verifyURL = strings.TrimSpace(startResp.Msg.GetVerificationUri())
	}
	if deviceCode == "" || userCode == "" || verifyURL == "" {
		return errors.New("server returned incomplete device authorization response")
	}

	interval := time.Duration(startResp.Msg.GetIntervalSeconds()) * time.Second
	if interval <= 0 {
		interval = defaultDevicePollInterval
	}
	if interval < minDevicePollInterval {
		interval = minDevicePollInterval
	}

	expiresIn := time.Duration(startResp.Msg.GetExpiresInSeconds()) * time.Second
	if expiresIn <= 0 {
		expiresIn = defaultDevicePollTTL
	}
	deadline := time.Now().Add(expiresIn)

	_, _ = fmt.Fprintf(os.Stderr, "\nOpen this URL in your browser to authorize this CLI:\n  %s\n\nUser code: %s\nWaiting for approval...\n",
		verifyURL,
		userCode,
	)

	timer := time.NewTimer(interval)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("login canceled: %w", context.Cause(ctx))
		case <-timer.C:
		}

		if time.Now().After(deadline) {
			return errors.New("device authorization expired; please run login again")
		}

		pollResp, pollErr := authClient.PollDeviceAuth(ctx, connect.NewRequest(&authv1.PollDeviceAuthRequest{
			DeviceCode: deviceCode,
		}))
		if pollErr != nil {
			if ctx.Err() != nil {
				return fmt.Errorf("login canceled: %w", context.Cause(ctx))
			}

			code := connect.CodeOf(pollErr)
			if code == connect.CodeUnavailable || code == connect.CodeDeadlineExceeded || code == connect.CodeResourceExhausted {
				slog.WarnContext(ctx, "transient error polling device authorization; retrying",
					slog.String("connect_code", code.String()),
				)
				timer.Reset(interval)
				continue
			}

			return fmt.Errorf("poll device authorization: %w", pollErr)
		}

		switch strings.ToUpper(strings.TrimSpace(pollResp.Msg.GetStatus())) {
		case service.DeviceAuthStatusPending:
			if time.Now().After(deadline) {
				return errors.New("device authorization expired; please run login again")
			}
			timer.Reset(interval)

		case service.DeviceAuthStatusDenied:
			return errors.New("device authorization was denied")

		case service.DeviceAuthStatusExpired, service.DeviceAuthStatusConsumed:
			return errors.New("device authorization expired; please run login again")

		case service.DeviceAuthStatusApproved:
			apiKey := strings.TrimSpace(pollResp.Msg.GetApiKey())
			if apiKey == "" {
				return errors.New("server approved login without returning an api key")
			}

			orgID := strings.TrimSpace(pollResp.Msg.GetOrgId())
			keyPrefix := strings.TrimSpace(pollResp.Msg.GetKeyPrefix())
			if keyPrefix == "" {
				keyPrefix = cliconfig.DeriveKeyPrefix(apiKey)
			}

			if err := cliconfig.SaveTo(cfgPath, cliconfig.Config{
				ServerURL: serverURL,
				OrgID:     orgID,
				APIKey:    apiKey,
				KeyPrefix: keyPrefix,
			}); err != nil {
				return err
			}

			_, _ = fmt.Fprintf(os.Stdout, "Logged in to %s\n", serverURL)
			if orgID != "" {
				_, _ = fmt.Fprintf(os.Stdout, "Org ID: %s\n", orgID)
			}
			_, _ = fmt.Fprintf(os.Stdout, "Key:    %s\nConfig: %s\n",
				cliconfig.MaskKey(keyPrefix, apiKey),
				cfgPath,
			)

			return nil

		default:
			return fmt.Errorf("unexpected device authorization status %q", pollResp.Msg.GetStatus())
		}
	}
}

func runLogout(args []string) error {
	fs := flag.NewFlagSet("logout", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("logout takes no positional arguments, got %q", strings.Join(fs.Args(), " "))
	}

	cfgPath, err := cliconfig.Path()
	if err != nil {
		return err
	}

	removed, err := cliconfig.DeleteFile(cfgPath)
	if err != nil {
		return err
	}

	if removed {
		_, _ = fmt.Fprintf(os.Stdout, "Logged out (removed %s).\n", cfgPath)
	} else {
		_, _ = fmt.Fprintf(os.Stdout, "Not logged in (no credentials found at %s).\n", cfgPath)
	}

	return nil
}

func runWhoami(config *bootstrap.Config, args []string) error {
	fs := flag.NewFlagSet("whoami", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var (
		localFlag  bool
		dbPath     string
		serverFlag string
		apiKeyFlag string
		tenantID   string
	)

	fs.BoolVar(&localFlag, "local", false, "force local SQLite mode")
	fs.StringVar(&dbPath, "db", "", "path to local SQLite database file (overrides AGENT_UNDO_DB_PATH)")
	fs.StringVar(&serverFlag, "server", "", "remote monitoring server base URL (overrides AGENT_UNDO_SERVER_URL)")
	fs.StringVar(&apiKeyFlag, "api-key", "", "API key for remote monitoring server (overrides AGENT_UNDO_API_KEY)")
	fs.StringVar(&tenantID, "tenant", "", "tenant/organization UUID")

	reordered := reorderFlagsFirst(args, map[string]bool{
		"db":      true,
		"server":  true,
		"api-key": true,
		"tenant":  true,
	})
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("whoami takes no positional arguments, got %q", strings.Join(fs.Args(), " "))
	}

	resolved, err := resolveBackend(localFlag, dbPath, serverFlag, apiKeyFlag, tenantID, config, false)
	if err != nil {
		return err
	}

	_, _ = fmt.Fprintf(os.Stdout, "Mode:     %s\n", resolved.mode)
	_, _ = fmt.Fprintf(os.Stdout, "Source:   %s\n", resolved.source)

	switch resolved.mode {
	case backendRemote:
		_, _ = fmt.Fprintf(os.Stdout, "Server:   %s\n", resolved.serverURL)
		if resolved.orgID != "" {
			_, _ = fmt.Fprintf(os.Stdout, "Org ID:   %s\n", resolved.orgID)
		}
		_, _ = fmt.Fprintf(os.Stdout, "API Key:  %s\n", cliconfig.MaskKey(resolved.keyPrefix, resolved.apiKey))
		if resolved.configPath != "" {
			_, _ = fmt.Fprintf(os.Stdout, "Config:   %s\n", resolved.configPath)
		}
	case backendPostgres:
		dsn := strings.TrimSpace(config.JournalDBURL)
		if dsn == "" {
			dsn = strings.TrimSpace(config.DatabaseURL)
		}
		_, _ = fmt.Fprintf(os.Stdout, "Database: %s\n", redactDatabaseURL(dsn))
		if effectiveTenant := resolveLocalTenantID(tenantID, config.DefaultTenantID); effectiveTenant != "" {
			_, _ = fmt.Fprintf(os.Stdout, "Tenant:   %s\n", effectiveTenant)
		}
	case backendSQLite:
		sqlitePath, pathErr := resolveSQLitePath(resolved.sqlitePath, config.AgentUndoDBPath)
		if pathErr != nil {
			return pathErr
		}
		_, _ = fmt.Fprintf(os.Stdout, "Database: %s\n", sqlitePath)
		if effectiveTenant := resolveLocalTenantID(tenantID, config.DefaultTenantID); effectiveTenant != "" {
			_, _ = fmt.Fprintf(os.Stdout, "Tenant:   %s\n", effectiveTenant)
		}
	}

	return nil
}

func runProxy(ctx context.Context, config *bootstrap.Config, args []string) error {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var (
		target     string
		dryRun     bool
		policyPath string
		clientName string
		localFlag  bool
		dbPath     string
		serverFlag string
		apiKeyFlag string
	)

	fs.StringVar(&target, "target", "", `target MCP server command (e.g. "npx -y @modelcontextprotocol/server-filesystem /tmp")`)
	fs.BoolVar(&dryRun, "dry-run", false, "intercept and snapshot reversible tool calls without forwarding them")
	fs.StringVar(&policyPath, "policy", "", "path to JSON policy configuration file (overrides POLICY_FILE)")
	fs.StringVar(&clientName, "client", "", "override MCP client name recorded on the run")
	fs.BoolVar(&localFlag, "local", false, "force local SQLite mode even when logged in or Postgres env vars are set")
	fs.StringVar(&dbPath, "db", "", "path to local SQLite database file (overrides AGENT_UNDO_DB_PATH)")
	fs.StringVar(&serverFlag, "server", "", "remote monitoring server base URL (overrides AGENT_UNDO_SERVER_URL)")
	fs.StringVar(&apiKeyFlag, "api-key", "", "API key for remote monitoring server (overrides AGENT_UNDO_API_KEY)")

	if err := fs.Parse(args); err != nil {
		return err
	}

	policyFlagSet := flagWasSet(fs, "policy")

	resolved, err := resolveBackend(localFlag, dbPath, serverFlag, apiKeyFlag, "", config, true)
	if err != nil {
		return err
	}

	if resolved.mode == backendRemote && policyFlagSet {
		return remotePolicyConflictError(resolved.source)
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

	var (
		interceptor mcp.Interceptor
		tenantID    string
	)

	if resolved.mode == backendRemote {
		localAdapters, closeAdapters, adapterErr := bootstrap.NewAdapterRegistry(ctx, policy.Config{}, config.TargetDatabaseURL)
		if adapterErr != nil {
			return adapterErr
		}
		defer closeAdapters()

		interceptor = mcp.NewRemoteInterceptor(resolved.serverURL, resolved.apiKey, remoteHTTPClient(), localAdapters)
		tenantID = resolved.orgID
	} else {
		policyRepo, journalRepo, closeDBs, openErr := openProxyBackends(ctx, config, resolved)
		if openErr != nil {
			return openErr
		}
		defer closeDBs()

		effectivePolicyPath, pathErr := resolvePolicyPath(policyPath, config.PolicyFile)
		if pathErr != nil {
			return pathErr
		}

		startupEngine, loadErr := bootstrap.LoadStartupPolicy(effectivePolicyPath)
		if loadErr != nil {
			return loadErr
		}

		registry, closeAdapters, adapterErr := bootstrap.NewAdapterRegistry(ctx, startupEngine.Config(), config.TargetDatabaseURL)
		if adapterErr != nil {
			return adapterErr
		}
		defer closeAdapters()

		policySvc := service.NewPolicyService(policyRepo, startupEngine, registry)
		interceptor = service.NewJournalService(journalRepo, policySvc, registry)
		tenantID = config.DefaultTenantID
	}

	proxy := mcp.NewProxy(interceptor, mcp.ProxyConfig{
		TenantID:      tenantID,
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
		limit      int
		offset     int
		tenantID   string
		localFlag  bool
		dbPath     string
		serverFlag string
		apiKeyFlag string
	)

	fs.IntVar(&limit, "limit", defaultCLIRunsLimit, "maximum number of runs to display")
	fs.IntVar(&offset, "offset", 0, "pagination offset")
	fs.StringVar(&tenantID, "tenant", "", "tenant UUID (defaults to DEFAULT_TENANT_ID in local/direct-db mode)")
	fs.BoolVar(&localFlag, "local", false, "force local SQLite mode even when logged in or Postgres env vars are set")
	fs.StringVar(&dbPath, "db", "", "path to local SQLite database file (overrides AGENT_UNDO_DB_PATH)")
	fs.StringVar(&serverFlag, "server", "", "remote monitoring server base URL (overrides AGENT_UNDO_SERVER_URL)")
	fs.StringVar(&apiKeyFlag, "api-key", "", "API key for remote monitoring server (overrides AGENT_UNDO_API_KEY)")

	reordered := reorderFlagsFirst(args, map[string]bool{
		"limit":   true,
		"offset":  true,
		"tenant":  true,
		"db":      true,
		"server":  true,
		"api-key": true,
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

	resolved, err := resolveBackend(localFlag, dbPath, serverFlag, apiKeyFlag, tenantID, config, false)
	if err != nil {
		return err
	}

	var runs []service.Run
	if resolved.mode == backendRemote {
		runClient := newRunServiceClient(resolved.serverURL, resolved.apiKey)
		rpcReq := connect.NewRequest(&journalv1.ListRunsRequest{
			TenantId: optionalNonEmptyString(resolved.orgID),
			Limit:    limit32,
			Offset:   offset32,
		})
		setOrgHeader(rpcReq.Header(), resolved.orgID)

		resp, listErr := runClient.ListRuns(ctx, rpcReq)
		if listErr != nil {
			return fmt.Errorf("list runs: %w", listErr)
		}

		runs = make([]service.Run, 0, len(resp.Msg.GetRuns()))
		for _, pb := range resp.Msg.GetRuns() {
			runs = append(runs, runFromProto(pb))
		}
	} else {
		effectiveTenant := resolveLocalTenantID(tenantID, config.DefaultTenantID)

		journalRepo, closeDB, openErr := openJournalBackend(ctx, config, resolved)
		if openErr != nil {
			return openErr
		}
		defer closeDB()

		journalSvc := service.NewJournalService(journalRepo, nil, nil)

		runs, err = journalSvc.ListRuns(ctx, effectiveTenant, limit32, offset32)
		if err != nil {
			return fmt.Errorf("list runs: %w", err)
		}
	}

	return printRuns(os.Stdout, runs)
}

func runInspect(ctx context.Context, prog string, config *bootstrap.Config, args []string) error {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var (
		tenantID   string
		localFlag  bool
		dbPath     string
		serverFlag string
		apiKeyFlag string
	)

	fs.StringVar(&tenantID, "tenant", "", "tenant UUID (defaults to DEFAULT_TENANT_ID in local/direct-db mode)")
	fs.BoolVar(&localFlag, "local", false, "force local SQLite mode even when logged in or Postgres env vars are set")
	fs.StringVar(&dbPath, "db", "", "path to local SQLite database file (overrides AGENT_UNDO_DB_PATH)")
	fs.StringVar(&serverFlag, "server", "", "remote monitoring server base URL (overrides AGENT_UNDO_SERVER_URL)")
	fs.StringVar(&apiKeyFlag, "api-key", "", "API key for remote monitoring server (overrides AGENT_UNDO_API_KEY)")

	reordered := reorderFlagsFirst(args, map[string]bool{
		"tenant":  true,
		"db":      true,
		"server":  true,
		"api-key": true,
	})

	if err := fs.Parse(reordered); err != nil {
		return err
	}

	if fs.NArg() != 1 {
		return fmt.Errorf("usage: %s inspect <run_id> [--tenant <uuid>] [--local] [--db <path>] [--server <url>] [--api-key <key>]", prog)
	}

	runID := strings.TrimSpace(fs.Arg(0))

	resolved, err := resolveBackend(localFlag, dbPath, serverFlag, apiKeyFlag, tenantID, config, false)
	if err != nil {
		return err
	}

	var (
		run     service.Run
		actions []service.Action
	)

	if resolved.mode == backendRemote {
		runClient := newRunServiceClient(resolved.serverURL, resolved.apiKey)

		getReq := connect.NewRequest(&journalv1.GetRunRequest{
			TenantId: optionalNonEmptyString(resolved.orgID),
			RunId:    runID,
		})
		setOrgHeader(getReq.Header(), resolved.orgID)

		getResp, getErr := runClient.GetRun(ctx, getReq)
		if getErr != nil {
			return fmt.Errorf("get run: %w", getErr)
		}
		run = runFromProto(getResp.Msg.GetRun())

		listReq := connect.NewRequest(&journalv1.ListActionsRequest{
			TenantId: optionalNonEmptyString(resolved.orgID),
			RunId:    runID,
		})
		setOrgHeader(listReq.Header(), resolved.orgID)

		listResp, listErr := runClient.ListActions(ctx, listReq)
		if listErr != nil {
			return fmt.Errorf("list actions: %w", listErr)
		}

		actions = make([]service.Action, 0, len(listResp.Msg.GetActions()))
		for _, pb := range listResp.Msg.GetActions() {
			actions = append(actions, actionFromProto(pb))
		}
	} else {
		effectiveTenant := resolveLocalTenantID(tenantID, config.DefaultTenantID)

		journalRepo, closeDB, openErr := openJournalBackend(ctx, config, resolved)
		if openErr != nil {
			return openErr
		}
		defer closeDB()

		journalSvc := service.NewJournalService(journalRepo, nil, nil)

		run, err = journalSvc.GetRun(ctx, effectiveTenant, runID)
		if err != nil {
			return fmt.Errorf("get run: %w", err)
		}

		actions, err = journalSvc.ListActions(ctx, effectiveTenant, runID)
		if err != nil {
			return fmt.Errorf("list actions: %w", err)
		}
	}

	return printInspect(os.Stdout, run, actions)
}

func runRollback(ctx context.Context, prog string, config *bootstrap.Config, args []string) error {
	fs := flag.NewFlagSet("rollback", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var (
		toSeq      int
		tenantID   string
		policyPath string
		localFlag  bool
		dbPath     string
		serverFlag string
		apiKeyFlag string
	)

	fs.IntVar(&toSeq, "to-seq", 0, "roll back actions strictly after this sequence number")
	fs.StringVar(&tenantID, "tenant", "", "tenant UUID (defaults to DEFAULT_TENANT_ID in local/direct-db mode)")
	fs.StringVar(&policyPath, "policy", "", "path to JSON policy configuration file (overrides POLICY_FILE)")
	fs.BoolVar(&localFlag, "local", false, "force local SQLite mode even when logged in or Postgres env vars are set")
	fs.StringVar(&dbPath, "db", "", "path to local SQLite database file (overrides AGENT_UNDO_DB_PATH)")
	fs.StringVar(&serverFlag, "server", "", "remote monitoring server base URL (overrides AGENT_UNDO_SERVER_URL)")
	fs.StringVar(&apiKeyFlag, "api-key", "", "API key for remote monitoring server (overrides AGENT_UNDO_API_KEY)")

	reordered := reorderFlagsFirst(args, map[string]bool{
		"to-seq":  true,
		"tenant":  true,
		"policy":  true,
		"db":      true,
		"server":  true,
		"api-key": true,
	})

	if err := fs.Parse(reordered); err != nil {
		return err
	}

	if fs.NArg() != 1 {
		return fmt.Errorf("usage: %s rollback <run_id> [--to-seq N] [--tenant <uuid>] [--policy <path>] [--local] [--db <path>] [--server <url>] [--api-key <key>]", prog)
	}

	policyFlagSet := flagWasSet(fs, "policy")
	toSeqSet := flagWasSet(fs, "to-seq")

	resolved, err := resolveBackend(localFlag, dbPath, serverFlag, apiKeyFlag, tenantID, config, false)
	if err != nil {
		return err
	}

	if resolved.mode == backendRemote && policyFlagSet {
		return remotePolicyConflictError(resolved.source)
	}

	var toSeq32 int32
	if toSeqSet {
		var parseErr error
		toSeq32, parseErr = parseNonNegativeInt32Flag("to-seq", toSeq)
		if parseErr != nil {
			return parseErr
		}
	}

	runID := strings.TrimSpace(fs.Arg(0))

	if resolved.mode == backendRemote {
		result, remoteErr := runRemoteRollback(ctx, resolved.serverURL, resolved.apiKey, resolved.orgID, runID, toSeqSet, toSeq32, config.TargetDatabaseURL)
		if remoteErr != nil {
			return fmt.Errorf("rollback run: %w", remoteErr)
		}

		return printRollbackResult(os.Stdout, result)
	}

	effectiveTenant := resolveLocalTenantID(tenantID, config.DefaultTenantID)

	var (
		journalRepo  service.JournalRepository
		policyRepo   service.PolicyRepository
		closeBackend func()
	)

	if resolved.mode == backendSQLite {
		store, closeStore, openErr := openSQLiteStore(ctx, config, resolved.sqlitePath)
		if openErr != nil {
			return openErr
		}

		journalRepo = store.JournalRepository()
		policyRepo = store.PolicyRepository()
		closeBackend = closeStore
	} else {
		journalDB, openErr := bootstrap.ConnectJournalDB(ctx, config)
		if openErr != nil {
			return openErr
		}

		journalRepo = journalDB
		closeBackend = journalDB.Close
	}
	defer closeBackend()

	effectivePolicyPath, err := resolvePolicyPath(policyPath, config.PolicyFile)
	if err != nil {
		return err
	}

	startupEngine, err := bootstrap.LoadStartupPolicy(effectivePolicyPath)
	if err != nil {
		return err
	}

	adapterCfg := startupEngine.Config()

	// If no explicit --policy file was supplied, prefer the tenant's active
	// stored policy (from SQLite or policy_db) so adapter roots/routes match.
	if strings.TrimSpace(policyPath) == "" {
		if policyRepo != nil {
			adapterCfg = resolveActivePolicyConfig(ctx, policyRepo, startupEngine, effectiveTenant, adapterCfg)
		} else if policyURL, urlErr := config.PolicyDatabaseURL(); urlErr == nil {
			policyDB, policyErr := policydb.New(ctx, policyURL)
			if policyErr != nil {
				slog.WarnContext(ctx, "could not connect to policy database for rollback; using startup policy",
					slog.Any("error", policyErr),
				)
			} else {
				defer policyDB.Close()

				adapterCfg = resolveActivePolicyConfig(ctx, policyDB, startupEngine, effectiveTenant, adapterCfg)
			}
		}
	}

	registry, closeAdapters, err := bootstrap.NewAdapterRegistry(ctx, adapterCfg, config.TargetDatabaseURL)
	if err != nil {
		return err
	}
	defer closeAdapters()

	journalSvc := service.NewJournalService(journalRepo, nil, registry)

	var result service.RollbackResult
	if toSeqSet {
		result, err = journalSvc.RollbackToSeq(ctx, effectiveTenant, runID, toSeq32)
	} else {
		result, err = journalSvc.RollbackRun(ctx, effectiveTenant, runID)
	}
	if err != nil {
		return fmt.Errorf("rollback run: %w", err)
	}

	return printRollbackResult(os.Stdout, result)
}

func runRemoteRollback(
	ctx context.Context,
	serverURL string,
	apiKey string,
	tenantID string,
	runID string,
	toSeqSet bool,
	toSeq int32,
	targetDatabaseURL string,
) (service.RollbackResult, error) {
	ingestClient := newIngestServiceClient(serverURL, apiKey)

	beginMsg := &ingestv1.BeginRollbackRequest{
		TenantId: optionalNonEmptyString(tenantID),
		RunId:    runID,
	}
	if toSeqSet {
		beginMsg.TargetSeqNum = new(toSeq)
	}

	beginReq := connect.NewRequest(beginMsg)
	setOrgHeader(beginReq.Header(), tenantID)

	beginResp, err := ingestClient.BeginRollback(ctx, beginReq)
	if err != nil {
		return service.RollbackResult{}, fmt.Errorf("begin rollback: %w", err)
	}

	leaseToken := beginResp.Msg.GetLeaseToken()
	candidates := beginResp.Msg.GetCandidates()

	result := service.RollbackResult{
		RunID:     beginResp.Msg.GetRunId(),
		RunStatus: beginResp.Msg.GetRunStatus(),
		Steps:     make([]service.RollbackStepResult, 0, len(candidates)),
	}

	finished := false

	var (
		aborted  bool
		abortErr error
	)

	defer func() {
		if finished {
			return
		}

		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), remoteCleanupTimeout)
		defer cancel()

		var errMsg *string
		if abortErr != nil {
			errMsg = new(abortErr.Error())
		}

		finishReq := connect.NewRequest(&ingestv1.FinishRollbackRequest{
			TenantId:     optionalNonEmptyString(tenantID),
			RunId:        result.RunID,
			LeaseToken:   leaseToken,
			Aborted:      true,
			ErrorMessage: errMsg,
		})
		setOrgHeader(finishReq.Header(), tenantID)

		if _, finishErr := ingestClient.FinishRollback(cleanupCtx, finishReq); finishErr != nil {
			slog.WarnContext(cleanupCtx, "failed to finish aborted remote rollback",
				slog.String("run_id", result.RunID),
				slog.Any("error", finishErr),
			)
		}
	}()

	pbPolicy := beginResp.Msg.GetPolicy()
	if pbPolicy == nil || strings.TrimSpace(pbPolicy.GetConfigJson()) == "" {
		abortErr = errors.New("server returned empty effective policy")

		return service.RollbackResult{}, abortErr
	}

	engine, err := policy.Parse([]byte(pbPolicy.GetConfigJson()))
	if err != nil {
		abortErr = fmt.Errorf("parse effective policy: %w", err)

		return service.RollbackResult{}, abortErr
	}

	registry, closeAdapters, err := bootstrap.NewAdapterRegistry(ctx, engine.Config(), targetDatabaseURL)
	if err != nil {
		abortErr = err

		return service.RollbackResult{}, err
	}
	defer closeAdapters()

	for _, candidate := range candidates {
		if ctxErr := ctx.Err(); ctxErr != nil {
			aborted = true
			abortErr = fmt.Errorf("rollback canceled: %w", ctxErr)

			break
		}

		var (
			stepStatus string
			stepErrMsg *string
			halt       bool
		)

		if !hasJSONInversePlan(candidate.InversePlanJson) {
			stepStatus = service.RollbackStepSkippedNoInverse
		} else if connAdapter, ok := registry.ByName(candidate.GetAdapterName()); !ok || connAdapter == nil {
			stepStatus = service.RollbackStepFailed
			stepErrMsg = new(fmt.Sprintf("adapter %q is not registered", candidate.GetAdapterName()))
			halt = true
		} else {
			adapterCtx := adapter.WithOrgID(ctx, tenantID)
			if execErr := connAdapter.ExecuteRollback(adapterCtx, json.RawMessage(candidate.GetInversePlanJson())); execErr != nil {
				stepStatus = service.RollbackStepFailed
				stepErrMsg = new(execErr.Error())
				halt = true
			} else {
				stepStatus = service.RollbackStepRolledBack
			}
		}

		stepCtx, cancelStep := detachedCleanupContext(ctx)
		stepReq := connect.NewRequest(&ingestv1.ReportRollbackStepRequest{
			TenantId:     optionalNonEmptyString(tenantID),
			RunId:        result.RunID,
			LeaseToken:   leaseToken,
			ActionId:     candidate.GetId(),
			Status:       stepStatus,
			ErrorMessage: stepErrMsg,
		})
		setOrgHeader(stepReq.Header(), tenantID)

		_, reportErr := ingestClient.ReportRollbackStep(stepCtx, stepReq)
		cancelStep()

		if reportErr != nil {
			aborted = true
			abortErr = fmt.Errorf("report rollback step for action %s: %w", candidate.GetId(), reportErr)

			break
		}

		switch stepStatus {
		case service.RollbackStepRolledBack:
			result.RolledBackCount++
		case service.RollbackStepSkippedNoInverse, service.RollbackStepSkippedClientOnly:
			result.SkippedCount++
		case service.RollbackStepFailed:
			result.ErrorMessage = stepErrMsg
		}

		result.Steps = append(result.Steps, service.RollbackStepResult{
			ActionID:     candidate.GetId(),
			SeqNum:       candidate.GetSeqNum(),
			ToolName:     candidate.GetToolName(),
			AdapterName:  candidate.GetAdapterName(),
			Status:       stepStatus,
			ErrorMessage: stepErrMsg,
		})

		if halt {
			break
		}
	}

	finishCtx, cancelFinish := detachedCleanupContext(ctx)
	defer cancelFinish()

	finishMsg := &ingestv1.FinishRollbackRequest{
		TenantId:     optionalNonEmptyString(tenantID),
		RunId:        result.RunID,
		LeaseToken:   leaseToken,
		Aborted:      aborted,
		ErrorMessage: result.ErrorMessage,
	}
	if abortErr != nil {
		finishMsg.ErrorMessage = new(abortErr.Error())
	}

	finishReq := connect.NewRequest(finishMsg)
	setOrgHeader(finishReq.Header(), tenantID)

	finishResp, finishErr := ingestClient.FinishRollback(finishCtx, finishReq)
	finished = true

	if abortErr != nil {
		if finishErr != nil {
			return service.RollbackResult{}, errors.Join(abortErr, fmt.Errorf("finish rollback: %w", finishErr))
		}

		return service.RollbackResult{}, abortErr
	}

	if finishErr != nil {
		return service.RollbackResult{}, fmt.Errorf("finish rollback: %w", finishErr)
	}

	result.RunStatus = finishResp.Msg.GetRunStatus()
	result.RolledBackCount = finishResp.Msg.GetRolledBackCount()
	result.SkippedCount = finishResp.Msg.GetSkippedCount()
	if finishResp.Msg.ErrorMessage != nil {
		result.ErrorMessage = new(*finishResp.Msg.ErrorMessage)
	}

	return result, nil
}

func printRuns(w io.Writer, runs []service.Run) error {
	if len(runs) == 0 {
		_, _ = fmt.Fprintln(w, "No runs found.")

		return nil
	}

	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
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

func printInspect(w io.Writer, run service.Run, actions []service.Action) error {
	_, _ = fmt.Fprintf(w, "Run:        %s\n", run.ID)
	_, _ = fmt.Fprintf(w, "Tenant:     %s\n", run.TenantID)
	_, _ = fmt.Fprintf(w, "Status:     %s\n", run.Status)
	_, _ = fmt.Fprintf(w, "Client:     %s\n", run.ClientName)
	_, _ = fmt.Fprintf(w, "Target:     %s\n", run.TargetCommand)
	_, _ = fmt.Fprintf(w, "Dry Run:    %t\n", run.DryRun)
	_, _ = fmt.Fprintf(w, "Created At: %s\n", formatTime(run.CreatedAt))
	_, _ = fmt.Fprintf(w, "Actions:    total=%d reversible=%d blocked=%d rolled_back=%d\n",
		run.TotalActions,
		run.ReversibleActions,
		run.BlockedActions,
		run.RolledBackActions,
	)

	if len(actions) == 0 {
		_, _ = fmt.Fprintln(w, "\nNo actions recorded.")

		return nil
	}

	_, _ = fmt.Fprintln(w, "\nActions:")

	for _, a := range actions {
		_, _ = fmt.Fprintf(w, "\n#%d  %s  [%s | %s | adapter=%s]\n",
			a.SeqNum,
			a.ToolName,
			a.Classification,
			a.Status,
			a.AdapterName,
		)
		_, _ = fmt.Fprintf(w, "    id:           %s\n", a.ID)
		_, _ = fmt.Fprintf(w, "    created_at:   %s\n", formatTime(a.CreatedAt))

		if a.RolledBackAt != nil && !a.RolledBackAt.IsZero() {
			_, _ = fmt.Fprintf(w, "    rolled_back:  %s\n", formatTime(*a.RolledBackAt))
		}

		if a.ErrorMessage != nil && strings.TrimSpace(*a.ErrorMessage) != "" {
			_, _ = fmt.Fprintf(w, "    error:        %s\n", *a.ErrorMessage)
		}

		_, _ = fmt.Fprintf(w, "    arguments:    %s\n", summarizeJSON(a.ArgumentsJSON))
		_, _ = fmt.Fprintf(w, "    before_state: %s\n", summarizeJSON(a.BeforeStateJSON))
		_, _ = fmt.Fprintf(w, "    after_state:  %s\n", summarizeJSON(a.AfterStateJSON))
		_, _ = fmt.Fprintf(w, "    inverse_plan: %s\n", summarizeJSON(a.InversePlanJSON))
	}

	return nil
}

func printRollbackResult(w io.Writer, result service.RollbackResult) error {
	_, _ = fmt.Fprintf(w, "Run:         %s\n", result.RunID)
	_, _ = fmt.Fprintf(w, "Run Status:  %s\n", result.RunStatus)
	_, _ = fmt.Fprintf(w, "Rolled Back: %d\n", result.RolledBackCount)
	_, _ = fmt.Fprintf(w, "Skipped:     %d\n", result.SkippedCount)

	if len(result.Steps) == 0 {
		_, _ = fmt.Fprintln(w, "\nNo actions required rollback.")
	} else {
		_, _ = fmt.Fprintln(w)

		tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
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

// resolveBackend enforces the exact CLI storage resolution order:
// 1. --local -> local SQLite
// 2. CLI flags (--server / --api-key)
// 3. Env vars (AGENT_UNDO_SERVER_URL / AGENT_UNDO_API_KEY)
// 4. Saved config (~/.config/agent-undo/config.json)
// 5. Direct Postgres (JOURNAL_DATABASE_URL / DATABASE_URL, plus POLICY_DATABASE_URL for proxy)
// 6. Default local SQLite (~/.local/share/agent-undo/undo.db)
func resolveBackend(
	localFlag bool,
	dbFlag string,
	serverFlag string,
	apiKeyFlag string,
	tenantFlag string,
	config *bootstrap.Config,
	includePolicyDB bool,
) (resolvedBackend, error) {
	trimmedDB := strings.TrimSpace(dbFlag)
	trimmedServerFlag := strings.TrimSpace(serverFlag)
	trimmedAPIKeyFlag := strings.TrimSpace(apiKeyFlag)
	trimmedTenantFlag := strings.TrimSpace(tenantFlag)

	if localFlag {
		if trimmedServerFlag != "" || trimmedAPIKeyFlag != "" {
			return resolvedBackend{}, errors.New("cannot combine --local with --server or --api-key")
		}

		return resolvedBackend{
			mode:       backendSQLite,
			source:     backendSourceLocalFlag,
			sqlitePath: trimmedDB,
		}, nil
	}

	if trimmedDB != "" && (trimmedServerFlag != "" || trimmedAPIKeyFlag != "") {
		return resolvedBackend{}, errors.New("cannot combine --db with --server or --api-key")
	}

	if trimmedDB != "" {
		return resolvedBackend{
			mode:       backendSQLite,
			source:     backendSourceDBFlag,
			sqlitePath: trimmedDB,
		}, nil
	}

	cfgPath, cfgPathErr := cliconfig.Path()
	var (
		savedCfg cliconfig.Config
		hasSaved bool
	)
	if cfgPathErr == nil {
		loaded, ok, loadErr := cliconfig.LoadFrom(cfgPath)
		if loadErr != nil {
			if trimmedServerFlag == "" && strings.TrimSpace(config.AgentUndoServerURL) == "" {
				return resolvedBackend{}, loadErr
			}
		} else {
			savedCfg = loaded
			hasSaved = ok
		}
	}

	envServer := strings.TrimSpace(config.AgentUndoServerURL)
	envAPIKey := strings.TrimSpace(config.AgentUndoAPIKey)

	if trimmedServerFlag != "" {
		serverURL, err := validateServerURL(trimmedServerFlag)
		if err != nil {
			return resolvedBackend{}, err
		}

		res := resolvedBackend{
			mode:      backendRemote,
			source:    backendSourceFlag,
			serverURL: serverURL,
			apiKey:    trimmedAPIKeyFlag,
			orgID:     trimmedTenantFlag,
		}
		if res.apiKey == "" {
			res.apiKey = envAPIKey
		}
		if hasSaved && savedCfg.ServerURL == serverURL {
			if res.apiKey == "" {
				res.apiKey = savedCfg.APIKey
				res.keyPrefix = savedCfg.KeyPrefix
				res.configPath = cfgPath
			}
			if res.orgID == "" {
				res.orgID = savedCfg.OrgID
			}
		}
		if res.keyPrefix == "" {
			res.keyPrefix = cliconfig.DeriveKeyPrefix(res.apiKey)
		}

		return res, nil
	}

	if envServer != "" {
		serverURL, err := validateServerURL(envServer)
		if err != nil {
			return resolvedBackend{}, err
		}

		res := resolvedBackend{
			mode:      backendRemote,
			source:    backendSourceEnv,
			serverURL: serverURL,
			apiKey:    trimmedAPIKeyFlag,
			orgID:     trimmedTenantFlag,
		}
		if res.apiKey == "" {
			res.apiKey = envAPIKey
		}
		if hasSaved && savedCfg.ServerURL == serverURL {
			if res.apiKey == "" {
				res.apiKey = savedCfg.APIKey
				res.keyPrefix = savedCfg.KeyPrefix
				res.configPath = cfgPath
			}
			if res.orgID == "" {
				res.orgID = savedCfg.OrgID
			}
		}
		if res.keyPrefix == "" {
			res.keyPrefix = cliconfig.DeriveKeyPrefix(res.apiKey)
		}

		return res, nil
	}

	if hasSaved && savedCfg.ServerURL != "" {
		serverURL, err := validateServerURL(savedCfg.ServerURL)
		if err != nil {
			return resolvedBackend{}, err
		}

		apiKey := trimmedAPIKeyFlag
		if apiKey == "" {
			apiKey = envAPIKey
		}
		keyPrefix := ""
		if apiKey == "" {
			apiKey = savedCfg.APIKey
			keyPrefix = savedCfg.KeyPrefix
		} else {
			keyPrefix = cliconfig.DeriveKeyPrefix(apiKey)
		}

		orgID := trimmedTenantFlag
		if orgID == "" {
			orgID = savedCfg.OrgID
		}

		return resolvedBackend{
			mode:       backendRemote,
			source:     backendSourceConfig,
			serverURL:  serverURL,
			apiKey:     apiKey,
			keyPrefix:  keyPrefix,
			orgID:      orgID,
			configPath: cfgPath,
		}, nil
	}

	hasPG := hasPostgresJournalConfig(config)
	if includePolicyDB {
		hasPG = hasPostgresProxyConfig(config)
	}
	if hasPG {
		return resolvedBackend{
			mode:   backendPostgres,
			source: backendSourcePostgres,
		}, nil
	}

	return resolvedBackend{
		mode:   backendSQLite,
		source: backendSourceDefault,
	}, nil
}

func validateServerURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid --server url %q: %w", raw, err)
	}

	if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return "", fmt.Errorf("invalid --server url %q: must include http/https scheme and host", raw)
	}

	return strings.TrimRight(trimmed, "/"), nil
}

func remotePolicyConflictError(source backendSource) error {
	if source == backendSourceConfig {
		return errors.New("cannot combine remote server (from saved config) with --policy; pass --local to run locally or remove --policy")
	}

	return errors.New("cannot combine --server (or AGENT_UNDO_SERVER_URL) with --policy")
}

func isValidAPIKeyFormat(apiKey string) bool {
	return strings.HasPrefix(apiKey, service.APIKeyPrefixLive) &&
		len(apiKey) > len(service.APIKeyPrefixLive) &&
		!strings.ContainsAny(apiKey, " \t\r\n")
}

func verifyRemoteAPIKey(ctx context.Context, serverURL, apiKey string) error {
	clientOpts := connectClientOptions(apiKey)
	httpClient := remoteHTTPClient()

	ingestClient := ingestv1connect.NewIngestServiceClient(httpClient, serverURL, clientOpts...)
	_, err := ingestClient.GetEffectivePolicy(ctx, connect.NewRequest(&ingestv1.GetEffectivePolicyRequest{}))
	if err == nil {
		return nil
	}

	if connect.CodeOf(err) == connect.CodePermissionDenied {
		runClient := journalv1connect.NewRunServiceClient(httpClient, serverURL, clientOpts...)
		if _, listErr := runClient.ListAdapters(ctx, connect.NewRequest(&journalv1.ListAdaptersRequest{})); listErr == nil {
			return nil
		}
	}

	return fmt.Errorf("verify api key against %s: %w", serverURL, err)
}

func defaultCLIClientName() string {
	host, err := os.Hostname()
	if err != nil || strings.TrimSpace(host) == "" {
		return "agent-undo-cli"
	}

	return truncateText("agent-undo-cli ("+strings.TrimSpace(host)+")", maxDeviceClientNameRunes)
}

func redactDatabaseURL(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "(configured)"
	}

	return parsed.Redacted()
}

func resolveLocalTenantID(tenantFlag, defaultTenantID string) string {
	if trimmed := strings.TrimSpace(tenantFlag); trimmed != "" {
		return trimmed
	}

	return defaultTenantID
}

func flagWasSet(fs *flag.FlagSet, name string) bool {
	set := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			set = true
		}
	})

	return set
}

func remoteHTTPClient() *http.Client {
	return &http.Client{Timeout: defaultRemoteRPCTimeout}
}

func connectClientOptions(apiKey string) []connect.ClientOption {
	if trimmed := strings.TrimSpace(apiKey); trimmed != "" {
		return []connect.ClientOption{connect.WithInterceptors(mcp.NewBearerAuthInterceptor(trimmed))}
	}

	return nil
}

func newRunServiceClient(serverURL, apiKey string) journalv1connect.RunServiceClient {
	return journalv1connect.NewRunServiceClient(remoteHTTPClient(), serverURL, connectClientOptions(apiKey)...)
}

func newIngestServiceClient(serverURL, apiKey string) ingestv1connect.IngestServiceClient {
	return ingestv1connect.NewIngestServiceClient(remoteHTTPClient(), serverURL, connectClientOptions(apiKey)...)
}

func setOrgHeader(header http.Header, tenantID string) {
	if trimmed := strings.TrimSpace(tenantID); trimmed != "" {
		header.Set(middleware.HeaderOrgID, trimmed)
	}
}

func optionalNonEmptyString(s string) *string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return nil
	}

	return new(trimmed)
}

func hasJSONInversePlan(raw *string) bool {
	if raw == nil {
		return false
	}

	trimmed := strings.TrimSpace(*raw)

	return trimmed != "" && trimmed != "null"
}

func detachedCleanupContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx.Err() == nil {
		if dl, ok := ctx.Deadline(); !ok || time.Until(dl) >= remoteCleanupTimeout {
			return ctx, func() {}
		}
	}

	return context.WithTimeout(context.WithoutCancel(ctx), remoteCleanupTimeout)
}

func runFromProto(pb *journalv1.Run) service.Run {
	if pb == nil {
		return service.Run{}
	}

	var createdAt time.Time
	if pb.GetCreatedAt() != nil {
		createdAt = pb.GetCreatedAt().AsTime()
	}

	return service.Run{
		ID:                pb.GetId(),
		TenantID:          pb.GetTenantId(),
		ClientName:        pb.GetClientName(),
		TargetCommand:     pb.GetTargetCommand(),
		DryRun:            pb.GetDryRun(),
		Status:            pb.GetStatus(),
		CreatedAt:         createdAt,
		TotalActions:      pb.GetTotalActions(),
		ReversibleActions: pb.GetReversibleActions(),
		BlockedActions:    pb.GetBlockedActions(),
		RolledBackActions: pb.GetRolledBackActions(),
	}
}

func actionFromProto(pb *journalv1.Action) service.Action {
	if pb == nil {
		return service.Action{}
	}

	var createdAt time.Time
	if pb.GetCreatedAt() != nil {
		createdAt = pb.GetCreatedAt().AsTime()
	}

	var rolledBackAt *time.Time
	if pb.GetRolledBackAt() != nil {
		rolledBackAt = new(pb.GetRolledBackAt().AsTime())
	}

	var errMsg *string
	if pb.ErrorMessage != nil {
		errMsg = new(*pb.ErrorMessage)
	}

	var beforeState, afterState, inversePlan json.RawMessage
	if pb.BeforeStateJson != nil {
		beforeState = json.RawMessage(*pb.BeforeStateJson)
	}
	if pb.AfterStateJson != nil {
		afterState = json.RawMessage(*pb.AfterStateJson)
	}
	if pb.InversePlanJson != nil {
		inversePlan = json.RawMessage(*pb.InversePlanJson)
	}

	return service.Action{
		ID:              pb.GetId(),
		RunID:           pb.GetRunId(),
		SeqNum:          pb.GetSeqNum(),
		ToolName:        pb.GetToolName(),
		AdapterName:     pb.GetAdapterName(),
		Classification:  pb.GetClassification(),
		ArgumentsJSON:   json.RawMessage(pb.GetArgumentsJson()),
		BeforeStateJSON: beforeState,
		AfterStateJSON:  afterState,
		InversePlanJSON: inversePlan,
		Status:          pb.GetStatus(),
		ErrorMessage:    errMsg,
		CreatedAt:       createdAt,
		RolledBackAt:    rolledBackAt,
	}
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

func hasPostgresJournalConfig(config *bootstrap.Config) bool {
	return strings.TrimSpace(config.JournalDBURL) != "" || strings.TrimSpace(config.DatabaseURL) != ""
}

func hasPostgresProxyConfig(config *bootstrap.Config) bool {
	return hasPostgresJournalConfig(config) || strings.TrimSpace(config.PolicyDBURL) != ""
}

func openProxyBackends(ctx context.Context, config *bootstrap.Config, resolved resolvedBackend) (service.PolicyRepository, service.JournalRepository, func(), error) {
	if resolved.mode == backendSQLite {
		store, closeStore, err := openSQLiteStore(ctx, config, resolved.sqlitePath)
		if err != nil {
			return nil, nil, nil, err
		}

		return store.PolicyRepository(), store.JournalRepository(), closeStore, nil
	}

	policyDB, journalDB, err := bootstrap.ConnectDualDBs(ctx, config)
	if err != nil {
		return nil, nil, nil, err
	}

	return policyDB, journalDB, func() {
		policyDB.Close()
		journalDB.Close()
	}, nil
}

func openJournalBackend(ctx context.Context, config *bootstrap.Config, resolved resolvedBackend) (service.JournalRepository, func(), error) {
	if resolved.mode == backendSQLite {
		store, closeStore, err := openSQLiteStore(ctx, config, resolved.sqlitePath)
		if err != nil {
			return nil, nil, err
		}

		return store.JournalRepository(), closeStore, nil
	}

	journalDB, err := bootstrap.ConnectJournalDB(ctx, config)
	if err != nil {
		return nil, nil, err
	}

	return journalDB, journalDB.Close, nil
}

func openSQLiteStore(ctx context.Context, config *bootstrap.Config, dbFlag string) (*sqlite.Store, func(), error) {
	resolvedPath, err := resolveSQLitePath(dbFlag, config.AgentUndoDBPath)
	if err != nil {
		return nil, nil, err
	}

	store, err := sqlite.Open(ctx, resolvedPath)
	if err != nil {
		return nil, nil, fmt.Errorf("open sqlite database %q: %w", resolvedPath, err)
	}

	slog.DebugContext(ctx, "opened sqlite store", slog.String("db_path", resolvedPath))

	closeStore := func() {
		if closeErr := store.Close(); closeErr != nil {
			slog.WarnContext(ctx, "failed to close sqlite store",
				slog.String("db_path", resolvedPath),
				slog.Any("error", closeErr),
			)
		}
	}

	return store, closeStore, nil
}

func resolvePolicyPath(policyFlag, envPath string) (string, error) {
	if candidate := strings.TrimSpace(policyFlag); candidate != "" {
		return expandHomePath(candidate)
	}

	if candidate := strings.TrimSpace(envPath); candidate != "" {
		return expandHomePath(candidate)
	}

	return "", nil
}

func resolveSQLitePath(dbFlag, envPath string) (string, error) {
	if candidate := strings.TrimSpace(dbFlag); candidate != "" {
		return expandHomePath(candidate)
	}

	if candidate := strings.TrimSpace(envPath); candidate != "" {
		return expandHomePath(candidate)
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory for default sqlite path: %w", err)
	}

	return filepath.Join(home, ".local", "share", "agent-undo", "undo.db"), nil
}

func expandHomePath(rawPath string) (string, error) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "~" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve home directory: %w", err)
		}

		return home, nil
	}

	if strings.HasPrefix(trimmed, "~/") || strings.HasPrefix(trimmed, `~\`) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve home directory: %w", err)
		}

		return filepath.Join(home, trimmed[2:]), nil
	}

	return trimmed, nil
}

func resolveActivePolicyConfig(
	ctx context.Context,
	policyRepo service.PolicyRepository,
	startupEngine *policy.Engine,
	tenantID string,
	fallbackCfg policy.Config,
) policy.Config {
	policySvc := service.NewPolicyService(policyRepo, startupEngine, nil)
	activeEngine, activeErr := policySvc.ActiveEngine(ctx, tenantID)
	if activeErr == nil && activeEngine != nil {
		return activeEngine.Config()
	}

	if activeErr != nil {
		slog.WarnContext(ctx, "could not load tenant policy for rollback; using startup policy",
			slog.String("tenant_id", tenantID),
			slog.Any("error", activeErr),
		)
	}

	return fallbackCfg
}

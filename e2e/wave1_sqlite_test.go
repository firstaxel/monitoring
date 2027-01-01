package e2e_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/firstaxel/monitoring/pkg/db/sqlite"
	"github.com/firstaxel/monitoring/pkg/mcp"
	"github.com/firstaxel/monitoring/pkg/policy"
	"github.com/firstaxel/monitoring/pkg/service"
)

// TestWave1ZeroServerSQLiteCLI exercises the complete Wave 1 zero-server local
// SQLite workflow (no PostgreSQL required): init, proxy, stdio framing purity,
// dry-run, runs, inspect, partial/full rollback, stored-policy fallback, --db
// overriding Postgres env vars, default HOME path, and AGENT_UNDO_DB_PATH.
func TestWave1ZeroServerSQLiteCLI(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	tmpDir := t.TempDir()

	cliBin := filepath.Join(tmpDir, "agent-undo")
	buildCmd := exec.CommandContext(ctx, "go", "build", "-o", cliBin, "./cmd/agent-undo")
	buildCmd.Dir = repoRoot
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build agent-undo binary: %v\n%s", err, string(out))
	}

	fakeHome := filepath.Join(tmpDir, "home")
	if err := os.MkdirAll(fakeHome, 0o700); err != nil {
		t.Fatalf("mkdir fakeHome: %v", err)
	}

	// Clean environment with zero Postgres env vars and isolated HOME so tests
	// never touch ~/.local/share/agent-undo or a local .env file.
	cleanEnv := func(extra ...string) []string {
		base := make([]string, 0, len(os.Environ())+len(extra)+2)
		for _, kv := range os.Environ() {
			k, _, _ := strings.Cut(kv, "=")
			switch k {
			case "DATABASE_URL", "POLICY_DATABASE_URL", "JOURNAL_DATABASE_URL",
				"TARGET_DATABASE_URL", "POLICY_FILE", "AGENT_UNDO_DB_PATH", "HOME":
				continue
			}
			base = append(base, kv)
		}
		base = append(base, "HOME="+fakeHome)
		base = append(base, extra...)
		return base
	}

	workDir := filepath.Join(tmpDir, "workspace")
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		t.Fatalf("mkdir workDir: %v", err)
	}

	t.Run("InitCommandEdgeCases", func(t *testing.T) {
		initPolicyPath := filepath.Join(workDir, "policy.json")

		// 1. Create starter policy and verify stdout snippets.
		cmd := exec.CommandContext(ctx, cliBin, "init", "--policy", initPolicyPath)
		cmd.Dir = workDir
		cmd.Env = cleanEnv()
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("agent-undo init failed: %v\nstderr=%s", err, stderr.String())
		}

		rawPolicy, err := os.ReadFile(initPolicyPath)
		if err != nil {
			t.Fatalf("read generated policy.json: %v", err)
		}
		eng, err := policy.Parse(rawPolicy)
		if err != nil {
			t.Fatalf("generated starter policy failed strict policy.Parse: %v", err)
		}
		if eng.Config().DefaultClassification != policy.Irreversible {
			t.Fatalf("expected fail-closed IRREVERSIBLE default, got %s", eng.Config().DefaultClassification)
		}

		outStr := stdout.String()
		for _, want := range []string{
			"Created starter fail-closed policy",
			"Claude Code",
			"Claude Desktop",
			"Cursor",
			workDir, // absolute workspaceDir in Claude Desktop / Cursor snippets
			"filesystem.allowed_roots",
		} {
			if !strings.Contains(outStr, want) {
				t.Errorf("init stdout missing %q:\n%s", want, outStr)
			}
		}

		// 2. Re-running init must NOT overwrite existing customized policy.
		customContent := []byte(`{"default_classification":"IRREVERSIBLE","rules":[]}`)
		if err := os.WriteFile(initPolicyPath, customContent, 0o600); err != nil {
			t.Fatalf("customize policy.json: %v", err)
		}
		cmd2 := exec.CommandContext(ctx, cliBin, "init", "--policy", initPolicyPath)
		cmd2.Dir = workDir
		cmd2.Env = cleanEnv()
		out2, err := cmd2.CombinedOutput()
		if err != nil {
			t.Fatalf("second init failed: %v\n%s", err, string(out2))
		}
		if !strings.Contains(string(out2), "already exists") {
			t.Fatalf("expected 'already exists' message, got:\n%s", string(out2))
		}
		after, err := os.ReadFile(initPolicyPath)
		if err != nil || !bytes.Equal(after, customContent) {
			t.Fatalf("second init overwrote existing policy file: got %q", string(after))
		}

		// 3. Directory path must be rejected.
		cmdDir := exec.CommandContext(ctx, cliBin, "init", "--policy", workDir)
		cmdDir.Dir = workDir
		cmdDir.Env = cleanEnv()
		if outDir, err := cmdDir.CombinedOutput(); err == nil {
			t.Fatalf("expected init --policy <dir> to fail, got output:\n%s", string(outDir))
		}

		// 4. Tilde expansion on --policy ~/tilde-policy.json.
		cmdTilde := exec.CommandContext(ctx, cliBin, "init", "--policy", "~/tilde-policy.json")
		cmdTilde.Dir = workDir
		cmdTilde.Env = cleanEnv()
		if outTilde, err := cmdTilde.CombinedOutput(); err != nil {
			t.Fatalf("init --policy ~/tilde-policy.json failed: %v\n%s", err, string(outTilde))
		}
		if _, err := os.Stat(filepath.Join(fakeHome, "tilde-policy.json")); err != nil {
			t.Fatalf("expected tilde-expanded policy in fakeHome: %v", err)
		}
	})

	t.Run("FullZeroServerProxyInspectRollbackAndDryRun", func(t *testing.T) {
		dbPath := filepath.Join(tmpDir, "e2e-local.db")
		policyFile := filepath.Join(tmpDir, "e2e-policy.json")
		markerFile := filepath.Join(tmpDir, "email-marker.txt")
		existingFile := filepath.Join(workDir, "existing.txt")
		createdFile := filepath.Join(workDir, "created.txt")

		if err := os.WriteFile(existingFile, []byte("original-content"), 0o600); err != nil {
			t.Fatalf("write existingFile: %v", err)
		}

		polCfg := policy.Config{
			DefaultClassification: policy.Irreversible,
			Rules: []policy.Rule{
				{Pattern: "read_file", Classification: policy.ReadOnly, Reason: "read-only"},
				{Pattern: "write_file", Classification: policy.Reversible, Reason: "reversible file write"},
				{Pattern: "send_email", Classification: policy.Irreversible, Reason: "irreversible email"},
			},
			Filesystem: policy.FilesystemConfig{
				Enabled:      true,
				AllowedRoots: []string{workDir},
				ToolPatterns: []string{"write_file", "read_file"},
			},
		}
		rawPol, err := json.MarshalIndent(polCfg, "", "  ")
		if err != nil {
			t.Fatalf("marshal policy: %v", err)
		}
		if err := os.WriteFile(policyFile, rawPol, 0o600); err != nil {
			t.Fatalf("write policyFile: %v", err)
		}

		testBin, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable: %v", err)
		}

		// Launch agent-undo proxy against a brand-new SQLite DB (which triggers
		// migration logging!) and ALSO set an unreachable DATABASE_URL to prove
		// explicit --db takes precedence over Postgres env vars.
		proxyCmd := exec.CommandContext(
			ctx,
			cliBin,
			"proxy",
			"--db", dbPath,
			"--policy", policyFile,
			"--client", "sqlite-e2e",
			"--",
			testBin,
		)
		proxyCmd.Dir = workDir
		proxyCmd.Env = cleanEnv(
			fakeMCPEnvKey+"=1",
			sendEmailMarkerEnvKey+"="+markerFile,
			"DATABASE_URL=postgres://invalid:invalid@127.0.0.1:1/unreachable?sslmode=disable",
		)

		stdinPipe, err := proxyCmd.StdinPipe()
		if err != nil {
			t.Fatalf("stdin pipe: %v", err)
		}
		stdoutPipe, err := proxyCmd.StdoutPipe()
		if err != nil {
			t.Fatalf("stdout pipe: %v", err)
		}
		var proxyStderr bytes.Buffer
		proxyCmd.Stderr = &proxyStderr

		if err := proxyCmd.Start(); err != nil {
			t.Fatalf("start proxy: %v", err)
		}

		reader := bufio.NewReader(stdoutPipe)
		callRPC := func(id int, method string, params any) mcp.Message {
			t.Helper()
			rawParams, mErr := json.Marshal(params)
			if mErr != nil {
				t.Fatalf("marshal params: %v", mErr)
			}
			rawReq, mErr := json.Marshal(fakeRPCRequest{
				JSONRPC: mcp.JSONRPCVersion,
				ID:      json.RawMessage(strings.TrimSpace(string(mustJSON(t, id)))),
				Method:  method,
				Params:  rawParams,
			})
			if mErr != nil {
				t.Fatalf("marshal req: %v", mErr)
			}
			if _, wErr := stdinPipe.Write(append(rawReq, '\n')); wErr != nil {
				t.Fatalf("write rpc req %d: %v", id, wErr)
			}

			// Every single stdout line MUST be valid JSON-RPC (no stray migration logs on stdout!).
			line, rErr := reader.ReadBytes('\n')
			if rErr != nil {
				t.Fatalf("read rpc resp %d: %v\nstderr=%s", id, rErr, proxyStderr.String())
			}
			var resp mcp.Message
			if uErr := json.Unmarshal(bytes.TrimSpace(line), &resp); uErr != nil {
				t.Fatalf("stdout polluted with non-JSON-RPC line %q: %v", string(line), uErr)
			}
			return resp
		}

		// 1. Initialize + read_file (READ_ONLY)
		respInit := callRPC(1, "initialize", map[string]any{"clientInfo": map[string]any{"name": "sqlite-e2e"}})
		if respInit.Error != nil {
			t.Fatalf("initialize error: %+v", respInit.Error)
		}

		respRead := callRPC(2, "tools/call", map[string]any{
			"name":      "read_file",
			"arguments": map[string]any{"path": existingFile},
		})
		if respRead.Error != nil {
			t.Fatalf("read_file error: %+v", respRead.Error)
		}

		// 2. write_file overwrite existingFile (seq 2, REVERSIBLE)
		respWrite1 := callRPC(3, "tools/call", map[string]any{
			"name":      "write_file",
			"arguments": map[string]any{"path": existingFile, "content": "mutated-content"},
		})
		if respWrite1.Error != nil {
			t.Fatalf("write_file existing error: %+v", respWrite1.Error)
		}

		// 3. write_file create createdFile (seq 3, REVERSIBLE)
		respWrite2 := callRPC(4, "tools/call", map[string]any{
			"name":      "write_file",
			"arguments": map[string]any{"path": createdFile, "content": "brand-new"},
		})
		if respWrite2.Error != nil {
			t.Fatalf("write_file created error: %+v", respWrite2.Error)
		}

		// 4. send_email (seq 4, IRREVERSIBLE -> BLOCKED)
		respBlocked := callRPC(5, "tools/call", map[string]any{
			"name":      "send_email",
			"arguments": map[string]any{"to": "ops@example.com"},
		})
		assertToolCallBlocked(t, respBlocked, "send_email")
		if _, err := os.Stat(markerFile); !os.IsNotExist(err) {
			t.Fatalf("blocked send_email should not have created marker file")
		}

		// Close stdin -> clean proxy exit + COMPLETED run.
		_ = stdinPipe.Close()
		// Drain any remaining stdout just in case; ensure zero stray lines.
		extra, _ := io.ReadAll(reader)
		if len(bytes.TrimSpace(extra)) > 0 {
			t.Fatalf("unexpected trailing stdout bytes after EOF: %q", string(extra))
		}
		if err := proxyCmd.Wait(); err != nil {
			t.Fatalf("proxy exited with error: %v\nstderr=%s", err, proxyStderr.String())
		}

		// Confirm mutations happened on disk before rollback.
		if b, err := os.ReadFile(existingFile); err != nil || string(b) != "mutated-content" {
			t.Fatalf("expected mutated-content, got %q err=%v", string(b), err)
		}
		if b, err := os.ReadFile(createdFile); err != nil || string(b) != "brand-new" {
			t.Fatalf("expected brand-new, got %q err=%v", string(b), err)
		}

		// CLI: agent-undo runs --db <dbPath>
		runsCmd := exec.CommandContext(ctx, cliBin, "runs", "--db", dbPath)
		runsCmd.Dir = workDir
		runsCmd.Env = cleanEnv("DATABASE_URL=postgres://invalid:invalid@127.0.0.1:1/unreachable?sslmode=disable")
		runsOut, err := runsCmd.CombinedOutput()
		if err != nil {
			t.Fatalf("agent-undo runs failed: %v\n%s", err, string(runsOut))
		}
		runID := extractFirstRunID(t, string(runsOut))

		// CLI: agent-undo inspect <runID> --db <dbPath> (flag AFTER positional arg!)
		inspectCmd := exec.CommandContext(ctx, cliBin, "inspect", runID, "--db", dbPath)
		inspectCmd.Dir = workDir
		inspectCmd.Env = cleanEnv()
		inspectOut, err := inspectCmd.CombinedOutput()
		if err != nil {
			t.Fatalf("agent-undo inspect failed: %v\n%s", err, string(inspectOut))
		}
		for _, want := range []string{"COMPLETED", "sqlite-e2e", "write_file", "send_email", "BLOCKED"} {
			if !strings.Contains(string(inspectOut), want) {
				t.Errorf("inspect output missing %q:\n%s", want, string(inspectOut))
			}
		}

		// CLI: partial rollback --to-seq 2 (should delete createdFile, keep existingFile mutated).
		rbPartial := exec.CommandContext(ctx, cliBin, "rollback", runID, "--to-seq", "2", "--policy", policyFile, "--db", dbPath)
		rbPartial.Dir = workDir
		rbPartial.Env = cleanEnv()
		rbPartialOut, err := rbPartial.CombinedOutput()
		if err != nil {
			t.Fatalf("partial rollback failed: %v\n%s", err, string(rbPartialOut))
		}
		if _, err := os.Stat(createdFile); !os.IsNotExist(err) {
			t.Fatalf("expected createdFile to be deleted by partial rollback")
		}
		if b, err := os.ReadFile(existingFile); err != nil || string(b) != "mutated-content" {
			t.Fatalf("expected existingFile still mutated after --to-seq 2, got %q err=%v", string(b), err)
		}

		// Store policy in SQLite and verify rollback WITHOUT --policy loads the stored tenant policy!
		store, err := sqlite.Open(ctx, dbPath)
		if err != nil {
			t.Fatalf("open sqlite to save policy: %v", err)
		}
		policySvc := service.NewPolicyService(store.PolicyRepository(), nil, nil)
		if _, err := policySvc.UpdatePolicy(ctx, service.UpdatePolicyRequest{
			TenantID:   "00000000-0000-0000-0000-000000000000",
			ConfigJSON: rawPol,
		}); err != nil {
			_ = store.Close()
			t.Fatalf("save tenant policy in sqlite: %v", err)
		}
		_ = store.Close()

		// CLI: full rollback WITHOUT --policy (must load allowed_roots from SQLite policy!).
		rbFull := exec.CommandContext(ctx, cliBin, "rollback", runID, "--db", dbPath)
		rbFull.Dir = workDir
		rbFull.Env = cleanEnv()
		rbFullOut, err := rbFull.CombinedOutput()
		if err != nil {
			t.Fatalf("full rollback using stored sqlite policy failed: %v\n%s", err, string(rbFullOut))
		}
		if !strings.Contains(string(rbFullOut), "ROLLED_BACK") {
			t.Fatalf("expected ROLLED_BACK status, got:\n%s", string(rbFullOut))
		}
		if b, err := os.ReadFile(existingFile); err != nil || string(b) != "original-content" {
			t.Fatalf("expected existingFile restored to original-content, got %q err=%v", string(b), err)
		}

		// CLI: --dry-run mode against SQLite (must not mutate existingFile).
		dryCmd := exec.CommandContext(
			ctx,
			cliBin,
			"proxy",
			"--dry-run",
			"--db", dbPath,
			"--policy", policyFile,
			"--",
			testBin,
		)
		dryCmd.Dir = workDir
		dryCmd.Env = cleanEnv(fakeMCPEnvKey + "=1")
		dryIn, err := dryCmd.StdinPipe()
		if err != nil {
			t.Fatalf("dry stdin: %v", err)
		}
		dryOut, err := dryCmd.StdoutPipe()
		if err != nil {
			t.Fatalf("dry stdout: %v", err)
		}
		if err := dryCmd.Start(); err != nil {
			t.Fatalf("start dry proxy: %v", err)
		}
		dryReader := bufio.NewReader(dryOut)
		rawDryReq, _ := json.Marshal(fakeRPCRequest{
			JSONRPC: mcp.JSONRPCVersion,
			ID:      json.RawMessage("1"),
			Method:  "tools/call",
			Params:  mustJSON(t, map[string]any{"name": "write_file", "arguments": map[string]any{"path": existingFile, "content": "should-not-write"}}),
		})
		_, _ = dryIn.Write(append(rawDryReq, '\n'))
		dryLine, err := dryReader.ReadBytes('\n')
		if err != nil {
			t.Fatalf("read dry resp: %v", err)
		}
		var dryResp fakeRPCResponse
		if err := json.Unmarshal(bytes.TrimSpace(dryLine), &dryResp); err != nil || dryResp.Error != nil {
			t.Fatalf("unexpected dry-run response: %q err=%v", string(dryLine), err)
		}
		_ = dryIn.Close()
		if err := dryCmd.Wait(); err != nil {
			t.Fatalf("dry proxy wait: %v", err)
		}
		if b, err := os.ReadFile(existingFile); err != nil || string(b) != "original-content" {
			t.Fatalf("dry-run should not have modified existingFile, got %q", string(b))
		}
	})

	t.Run("DefaultHomePathAndEnvExpansion", func(t *testing.T) {
		// 1. Default path ~/.local/share/agent-undo/undo.db with zero flags and zero DB env vars.
		cmdDefault := exec.CommandContext(ctx, cliBin, "runs")
		cmdDefault.Dir = workDir
		cmdDefault.Env = cleanEnv()
		if out, err := cmdDefault.CombinedOutput(); err != nil {
			t.Fatalf("agent-undo runs (default sqlite path) failed: %v\n%s", err, string(out))
		}
		defaultDB := filepath.Join(fakeHome, ".local", "share", "agent-undo", "undo.db")
		if _, err := os.Stat(defaultDB); err != nil {
			t.Fatalf("expected default sqlite db at %s: %v", defaultDB, err)
		}

		// 2. AGENT_UNDO_DB_PATH with ~/ expansion.
		cmdEnv := exec.CommandContext(ctx, cliBin, "runs")
		cmdEnv.Dir = workDir
		cmdEnv.Env = cleanEnv("AGENT_UNDO_DB_PATH=~/custom-db/undo.db")
		if out, err := cmdEnv.CombinedOutput(); err != nil {
			t.Fatalf("agent-undo runs (AGENT_UNDO_DB_PATH=~/...) failed: %v\n%s", err, string(out))
		}
		customDB := filepath.Join(fakeHome, "custom-db", "undo.db")
		if _, err := os.Stat(customDB); err != nil {
			t.Fatalf("expected tilde-expanded AGENT_UNDO_DB_PATH at %s: %v", customDB, err)
		}

		// 3. Tilde expansion on --policy in proxy and rollback (e.g. from JSON config or POLICY_FILE=~/...).
		tildePol := filepath.Join(fakeHome, "tilde-proxy-policy.json")
		if err := os.WriteFile(tildePol, []byte(`{"default_classification":"IRREVERSIBLE"}`), 0o600); err != nil {
			t.Fatalf("write tildePol: %v", err)
		}
		testBin, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable: %v", err)
		}
		initFrame, _ := json.Marshal(fakeRPCRequest{
			JSONRPC: mcp.JSONRPCVersion,
			ID:      json.RawMessage("1"),
			Method:  "initialize",
			Params:  mustJSON(t, map[string]any{"clientInfo": map[string]any{"name": "tilde-test"}}),
		})
		cmdTildeProxy := exec.CommandContext(ctx, cliBin, "proxy", "--policy", "~/tilde-proxy-policy.json", "--db", customDB, "--", testBin)
		cmdTildeProxy.Dir = workDir
		cmdTildeProxy.Env = cleanEnv(fakeMCPEnvKey + "=1")
		cmdTildeProxy.Stdin = bytes.NewReader(append(initFrame, '\n'))
		if out, err := cmdTildeProxy.CombinedOutput(); err != nil {
			t.Fatalf("proxy --policy ~/tilde-proxy-policy.json failed: %v\n%s", err, string(out))
		}

		// Also verify POLICY_FILE=~/... expansion in rollback.
		runsCmd := exec.CommandContext(ctx, cliBin, "runs", "--db", customDB)
		runsCmd.Dir = workDir
		runsCmd.Env = cleanEnv()
		runsOut, err := runsCmd.CombinedOutput()
		if err != nil {
			t.Fatalf("runs on customDB: %v\n%s", err, string(runsOut))
		}
		tildeRunID := extractFirstRunID(t, string(runsOut))
		cmdTildeRB := exec.CommandContext(ctx, cliBin, "rollback", tildeRunID, "--db", customDB)
		cmdTildeRB.Dir = workDir
		cmdTildeRB.Env = cleanEnv("POLICY_FILE=~/tilde-proxy-policy.json")
		if out, err := cmdTildeRB.CombinedOutput(); err != nil {
			t.Fatalf("rollback with POLICY_FILE=~/tilde-proxy-policy.json failed: %v\n%s", err, string(out))
		}
	})

	t.Run("InitStarterPolicyWorksEndToEndWithProxyAndRollback", func(t *testing.T) {
		starterDir := filepath.Join(tmpDir, "starter-e2e")
		if err := os.MkdirAll(starterDir, 0o700); err != nil {
			t.Fatalf("mkdir starterDir: %v", err)
		}
		starterDB := filepath.Join(starterDir, "undo.db")
		starterTarget := filepath.Join(starterDir, "hello.txt")
		if err := os.WriteFile(starterTarget, []byte("before"), 0o600); err != nil {
			t.Fatalf("seed starterTarget: %v", err)
		}

		// Run `agent-undo init` in starterDir -> writes ./policy.json with allowed_roots: ["."].
		initCmd := exec.CommandContext(ctx, cliBin, "init")
		initCmd.Dir = starterDir
		initCmd.Env = cleanEnv()
		if out, err := initCmd.CombinedOutput(); err != nil {
			t.Fatalf("agent-undo init: %v\n%s", err, string(out))
		}

		testBin, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable: %v", err)
		}

		// Immediately run proxy with the generated ./policy.json and write to hello.txt (relative path!).
		pCmd := exec.CommandContext(ctx, cliBin, "proxy", "--db", starterDB, "--policy", "./policy.json", "--", testBin)
		pCmd.Dir = starterDir
		pCmd.Env = cleanEnv(fakeMCPEnvKey + "=1")
		inPipe, err := pCmd.StdinPipe()
		if err != nil {
			t.Fatalf("stdin: %v", err)
		}
		outPipe, err := pCmd.StdoutPipe()
		if err != nil {
			t.Fatalf("stdout: %v", err)
		}
		var errBuf bytes.Buffer
		pCmd.Stderr = &errBuf
		if err := pCmd.Start(); err != nil {
			t.Fatalf("start proxy: %v", err)
		}
		rd := bufio.NewReader(outPipe)
		reqBytes, _ := json.Marshal(fakeRPCRequest{
			JSONRPC: mcp.JSONRPCVersion,
			ID:      json.RawMessage("1"),
			Method:  "tools/call",
			Params:  mustJSON(t, map[string]any{"name": "write_file", "arguments": map[string]any{"path": "hello.txt", "content": "after"}}),
		})
		_, _ = inPipe.Write(append(reqBytes, '\n'))
		line, err := rd.ReadBytes('\n')
		if err != nil {
			t.Fatalf("read resp: %v\nstderr=%s", err, errBuf.String())
		}
		var msg mcp.Message
		if err := json.Unmarshal(bytes.TrimSpace(line), &msg); err != nil {
			t.Fatalf("unmarshal resp %q: %v", string(line), err)
		}
		if res := decodeToolResult(t, msg); res.IsError {
			t.Fatalf("starter policy unexpectedly blocked write_file on ./hello.txt: %+v", res.Content)
		}
		_ = inPipe.Close()
		if err := pCmd.Wait(); err != nil {
			t.Fatalf("proxy wait: %v\nstderr=%s", err, errBuf.String())
		}
		if b, err := os.ReadFile(starterTarget); err != nil || string(b) != "after" {
			t.Fatalf("expected 'after', got %q err=%v", string(b), err)
		}

		runsCmd := exec.CommandContext(ctx, cliBin, "runs", "--db", starterDB)
		runsCmd.Dir = starterDir
		runsCmd.Env = cleanEnv()
		runsOut, err := runsCmd.CombinedOutput()
		if err != nil {
			t.Fatalf("runs: %v\n%s", err, string(runsOut))
		}
		runID := extractFirstRunID(t, string(runsOut))

		rbCmd := exec.CommandContext(ctx, cliBin, "rollback", runID, "--policy", "./policy.json", "--db", starterDB)
		rbCmd.Dir = starterDir
		rbCmd.Env = cleanEnv()
		if out, err := rbCmd.CombinedOutput(); err != nil {
			t.Fatalf("rollback with starter ./policy.json failed: %v\n%s", err, string(out))
		}
		if b, err := os.ReadFile(starterTarget); err != nil || string(b) != "before" {
			t.Fatalf("expected starterTarget restored to 'before', got %q err=%v", string(b), err)
		}
	})
}

func mustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return b
}

func extractFirstRunID(t *testing.T, runsOutput string) string {
	t.Helper()
	for line := range strings.SplitSeq(runsOutput, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] == "RUN" {
			continue
		}
		if len(fields[0]) == 36 && strings.Count(fields[0], "-") == 4 {
			return fields[0]
		}
	}
	t.Fatalf("could not extract run ID from runs output:\n%s", runsOutput)
	return ""
}

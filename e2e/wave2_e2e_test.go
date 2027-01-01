package e2e_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	ingestv1 "github.com/firstaxel/monitoring/gen/ingest/v1"
	"github.com/firstaxel/monitoring/gen/ingest/v1/ingestv1connect"
	policyv1 "github.com/firstaxel/monitoring/gen/policy/v1"
	"github.com/firstaxel/monitoring/pkg/adapter"
	"github.com/firstaxel/monitoring/pkg/mcp"
	"github.com/firstaxel/monitoring/pkg/policy"
	"github.com/firstaxel/monitoring/pkg/service"
)

type fakeIngestHandler struct {
	ingestv1connect.UnimplementedIngestServiceHandler
	policyCalls atomic.Int32
}

func (f *fakeIngestHandler) GetEffectivePolicy(
	_ context.Context,
	req *connect.Request[ingestv1.GetEffectivePolicyRequest],
) (*connect.Response[ingestv1.GetEffectivePolicyResponse], error) {
	f.policyCalls.Add(1)
	if req.Header().Get("Authorization") != "Bearer au_live_e2e12345secret" {
		return nil, connect.NewError(connect.CodeUnauthenticated, nil)
	}
	if req.Msg.GetIfNoneMatchVersion() == 7 {
		return connect.NewResponse(&ingestv1.GetEffectivePolicyResponse{
			NotModified: true,
		}), nil
	}
	return connect.NewResponse(&ingestv1.GetEffectivePolicyResponse{
		Policy: &policyv1.Policy{
			Version:    7,
			ConfigJson: `{"default_classification":"IRREVERSIBLE","rules":[{"pattern":"read_file","classification":"READ_ONLY"}]}`,
			IsDefault:  false,
		},
		Version: 7,
	}), nil
}

func TestWave2RemoteInterceptorFailClosedAndCLIAuthAndInstallers(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()

	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}

	t.Run("RemoteInterceptor fails closed when server unreachable", func(t *testing.T) {
		closedSrv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		deadURL := closedSrv.URL
		closedSrv.Close()

		ri := mcp.NewRemoteInterceptor(deadURL, "au_live_dead", &http.Client{Timeout: time.Second}, adapter.NewRegistry())
		forwardCalled := false
		res, err := ri.InterceptCall(ctx, service.InterceptRequest{
			RunID:     "run-1",
			ToolName:  "write_file",
			Arguments: json.RawMessage(`{"path":"/tmp/x"}`),
		}, func(context.Context) (json.RawMessage, error) {
			forwardCalled = true
			return json.RawMessage(`{"ok":true}`), nil
		})
		if err != nil {
			t.Fatalf("expected fail-closed result instead of error, got %v", err)
		}
		if !res.Blocked || res.Classification != policy.Irreversible || forwardCalled {
			t.Fatalf("expected BLOCKED irreversible without forwarding, got %+v forwardCalled=%v", res, forwardCalled)
		}
		if !strings.Contains(res.Reason, "unreachable") {
			t.Fatalf("expected unreachable reason, got %q", res.Reason)
		}
	})

	t.Run("CLI login, whoami, logout, and --local config resolution", func(t *testing.T) {
		mockIngest := &fakeIngestHandler{}
		mux := http.NewServeMux()
		path, handler := ingestv1connect.NewIngestServiceHandler(mockIngest)
		mux.Handle(path, handler)
		srv := httptest.NewServer(mux)
		defer srv.Close()

		tmpDir := t.TempDir()
		cliBin := filepath.Join(tmpDir, "agent-undo")
		buildCmd := exec.CommandContext(ctx, "go", "build", "-o", cliBin, "./cmd/agent-undo")
		buildCmd.Dir = repoRoot
		if out, err := buildCmd.CombinedOutput(); err != nil {
			t.Fatalf("build agent-undo: %v\n%s", err, string(out))
		}

		fakeHome := filepath.Join(tmpDir, "home")
		fakeXDG := filepath.Join(tmpDir, "xdg")
		if err := os.MkdirAll(fakeHome, 0o700); err != nil {
			t.Fatalf("mkdir fakeHome: %v", err)
		}
		if err := os.MkdirAll(fakeXDG, 0o700); err != nil {
			t.Fatalf("mkdir fakeXDG: %v", err)
		}

		cleanEnv := make([]string, 0, len(os.Environ())+3)
		for _, kv := range os.Environ() {
			k, _, _ := strings.Cut(kv, "=")
			switch k {
			case "DATABASE_URL", "POLICY_DATABASE_URL", "JOURNAL_DATABASE_URL",
				"AGENT_UNDO_SERVER_URL", "AGENT_UNDO_API_KEY", "AGENT_UNDO_DB_PATH",
				"HOME", "XDG_CONFIG_HOME":
				continue
			}
			cleanEnv = append(cleanEnv, kv)
		}
		cleanEnv = append(cleanEnv, "HOME="+fakeHome, "XDG_CONFIG_HOME="+fakeXDG)

		const apiKey = "au_live_e2e12345secret"

		// 1. login --api-key
		loginCmd := exec.CommandContext(ctx, cliBin, "login", "--server", srv.URL, "--api-key", apiKey)
		loginCmd.Env = cleanEnv
		loginOut, err := loginCmd.CombinedOutput()
		if err != nil {
			t.Fatalf("agent-undo login failed: %v\n%s", err, string(loginOut))
		}
		if strings.Contains(string(loginOut), apiKey) {
			t.Fatalf("login output leaked plaintext API key: %s", string(loginOut))
		}
		if mockIngest.policyCalls.Load() != 1 {
			t.Fatalf("expected login to verify API key against IngestService, calls=%d", mockIngest.policyCalls.Load())
		}

		cfgPath := filepath.Join(fakeXDG, "agent-undo", "config.json")
		if runtime.GOOS != "windows" {
			info, statErr := os.Stat(cfgPath)
			if statErr != nil {
				t.Fatalf("stat config.json: %v", statErr)
			}
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("expected config.json mode 0600, got %04o", info.Mode().Perm())
			}
		}

		// 2. whoami -> remote mode with masked key.
		whoamiCmd := exec.CommandContext(ctx, cliBin, "whoami")
		whoamiCmd.Env = cleanEnv
		whoamiOut, err := whoamiCmd.CombinedOutput()
		if err != nil {
			t.Fatalf("agent-undo whoami failed: %v\n%s", err, string(whoamiOut))
		}
		whoamiStr := string(whoamiOut)
		if !strings.Contains(whoamiStr, "Mode:     remote") || !strings.Contains(whoamiStr, srv.URL) {
			t.Fatalf("unexpected whoami output:\n%s", whoamiStr)
		}
		if strings.Contains(whoamiStr, apiKey) || !strings.Contains(whoamiStr, "au_live_e2e12345...") {
			t.Fatalf("whoami failed to mask API key:\n%s", whoamiStr)
		}

		// 3. whoami --local overrides saved login.
		localCmd := exec.CommandContext(ctx, cliBin, "whoami", "--local")
		localCmd.Env = cleanEnv
		localOut, err := localCmd.CombinedOutput()
		if err != nil {
			t.Fatalf("agent-undo whoami --local failed: %v\n%s", err, string(localOut))
		}
		if !strings.Contains(string(localOut), "Mode:     sqlite") {
			t.Fatalf("expected whoami --local to report sqlite mode, got:\n%s", string(localOut))
		}

		// 4. logout deletes config file.
		logoutCmd := exec.CommandContext(ctx, cliBin, "logout")
		logoutCmd.Env = cleanEnv
		logoutOut, err := logoutCmd.CombinedOutput()
		if err != nil {
			t.Fatalf("agent-undo logout failed: %v\n%s", err, string(logoutOut))
		}
		if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
			t.Fatalf("expected config.json deleted after logout, err=%v", err)
		}
	})

	t.Run("Installer scripts syntax and dry-run smoke checks", func(t *testing.T) {
		cliScript := filepath.Join(repoRoot, "scripts", "install-cli.sh")
		serverScript := filepath.Join(repoRoot, "scripts", "install-server.sh")

		for _, script := range []string{cliScript, serverScript} {
			cmd := exec.CommandContext(ctx, "sh", "-n", script)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("sh -n %s failed: %v\n%s", script, err, string(out))
			}
		}

		tmpDir := t.TempDir()
		cliDry := exec.CommandContext(ctx, "sh", cliScript, "--dry-run", "--version", "v0.1.0", "--install-dir", filepath.Join(tmpDir, "bin"))
		cliDryOut, err := cliDry.CombinedOutput()
		if err != nil {
			t.Fatalf("install-cli.sh --dry-run failed: %v\n%s", err, string(cliDryOut))
		}
		if !strings.Contains(string(cliDryOut), "[dry-run]") {
			t.Fatalf("expected [dry-run] output from install-cli.sh, got:\n%s", string(cliDryOut))
		}

		srvDry := exec.CommandContext(ctx, "sh", serverScript, "--dry-run", "--non-interactive", "--dir", filepath.Join(tmpDir, "stack"))
		srvDryOut, err := srvDry.CombinedOutput()
		if err != nil {
			t.Fatalf("install-server.sh --dry-run failed: %v\n%s", err, string(srvDryOut))
		}
		if !strings.Contains(string(srvDryOut), "[dry-run]") {
			t.Fatalf("expected [dry-run] output from install-server.sh, got:\n%s", string(srvDryOut))
		}
	})
}

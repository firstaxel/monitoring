package e2e_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	journalv1 "github.com/firstaxel/monitoring/gen/journal/v1"
	"github.com/firstaxel/monitoring/gen/journal/v1/journalv1connect"
	policyv1 "github.com/firstaxel/monitoring/gen/policy/v1"
	"github.com/firstaxel/monitoring/gen/policy/v1/policyv1connect"
	"github.com/firstaxel/monitoring/pkg/mcp"
	"github.com/firstaxel/monitoring/pkg/policy"
)

const (
	defaultPolicyDBURL  = "postgres://postgres:postgres@localhost:5433/policy_db?sslmode=disable"
	defaultJournalDBURL = "postgres://postgres:postgres@localhost:5433/journal_db?sslmode=disable"
	defaultTargetDBURL  = "postgres://postgres:postgres@localhost:5433/target_test_db?sslmode=disable"

	fakeMCPEnvKey         = "E2E_FAKE_MCP"
	restBaseURLEnvKey     = "E2E_REST_BASE_URL"
	restTokenEnvKey       = "E2E_REST_TOKEN"
	sendEmailMarkerEnvKey = "E2E_SEND_EMAIL_MARKER"
	requireDBEnvKey       = "E2E_REQUIRE_DB"
	restAuthToken         = "Bearer e2e-secret-token-42"

	largeFileBytes = 120 * 1024 // 120 KiB (> 64 KiB scanner limit)
)

// TestMain intercepts child re-execs when E2E_FAKE_MCP=1 so this test binary
// doubles as a real newline-delimited JSON-RPC 2.0 stdio MCP server.
func TestMain(m *testing.M) {
	if os.Getenv(fakeMCPEnvKey) == "1" {
		if err := runFakeMCPServer(); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "fake mcp server error: %v\n", err)
			os.Exit(1)
		}

		os.Exit(0)
	}

	os.Exit(m.Run())
}

// --- Fake MCP Server (re-exec helper) ---

type fakeRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type fakeRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *mcp.RPCError   `json:"error,omitempty"`
}

func runFakeMCPServer() error {
	ctx := context.Background()
	reader := bufio.NewReader(os.Stdin)
	writer := bufio.NewWriter(os.Stdout)

	var targetConn *pgx.Conn
	defer func() {
		if targetConn != nil {
			_ = targetConn.Close(ctx)
		}
	}()

	getTargetConn := func() (*pgx.Conn, error) {
		if targetConn != nil {
			return targetConn, nil
		}

		targetURL := strings.TrimSpace(os.Getenv("TARGET_DATABASE_URL"))
		if targetURL == "" {
			return nil, errors.New("TARGET_DATABASE_URL is not set")
		}

		conn, err := pgx.Connect(ctx, targetURL)
		if err != nil {
			return nil, fmt.Errorf("connect target db: %w", err)
		}

		targetConn = conn

		return targetConn, nil
	}

	httpClient := &http.Client{Timeout: 10 * time.Second}

	for {
		line, readErr := reader.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)

		if len(trimmed) > 0 {
			var req fakeRPCRequest
			if err := json.Unmarshal(trimmed, &req); err != nil {
				if writeErr := writeFakeResponse(writer, fakeRPCResponse{
					JSONRPC: mcp.JSONRPCVersion,
					ID:      json.RawMessage("null"),
					Error:   &mcp.RPCError{Code: -32700, Message: fmt.Sprintf("parse error: %v", err)},
				}); writeErr != nil {
					return writeErr
				}
			} else if len(bytes.TrimSpace(req.ID)) > 0 && !bytes.Equal(bytes.TrimSpace(req.ID), []byte("null")) {
				resp := handleFakeMCPRequest(ctx, req, httpClient, getTargetConn)
				if writeErr := writeFakeResponse(writer, resp); writeErr != nil {
					return writeErr
				}
			}
		}

		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return nil
			}

			return readErr
		}
	}
}

func writeFakeResponse(w *bufio.Writer, resp fakeRPCResponse) error {
	raw, err := json.Marshal(resp)
	if err != nil {
		return err
	}

	if _, err := w.Write(raw); err != nil {
		return err
	}

	if err := w.WriteByte('\n'); err != nil {
		return err
	}

	return w.Flush()
}

func handleFakeMCPRequest(
	ctx context.Context,
	req fakeRPCRequest,
	httpClient *http.Client,
	getTargetConn func() (*pgx.Conn, error),
) fakeRPCResponse {
	switch req.Method {
	case mcp.MethodInitialize:
		return fakeRPCResponse{
			JSONRPC: mcp.JSONRPCVersion,
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": "2024-11-05",
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
				"serverInfo": map[string]any{
					"name":    "e2e-fake-mcp",
					"version": "1.0.0",
				},
			},
		}

	case "tools/list":
		return fakeRPCResponse{
			JSONRPC: mcp.JSONRPCVersion,
			ID:      req.ID,
			Result: map[string]any{
				"tools": []map[string]any{
					{"name": "write_file", "description": "Write file contents"},
					{"name": "edit_file", "description": "Overwrite file contents"},
					{"name": "move_file", "description": "Move or rename a file"},
					{"name": "delete_file", "description": "Delete a file"},
					{"name": "update_ticket", "description": "PATCH a ticket via REST"},
					{"name": "execute_sql", "description": "Execute SQL against target Postgres"},
					{"name": "send_email", "description": "Send an external email"},
				},
			},
		}

	case mcp.MethodToolsCall:
		params, err := mcp.ParseToolCallParams(req.Params)
		if err != nil {
			return fakeRPCResponse{
				JSONRPC: mcp.JSONRPCVersion,
				ID:      req.ID,
				Error:   &mcp.RPCError{Code: mcp.JSONRPCInvalidParamsCode, Message: err.Error()},
			}
		}

		toolRes := executeFakeTool(ctx, params.Name, params.Arguments, httpClient, getTargetConn)

		return fakeRPCResponse{
			JSONRPC: mcp.JSONRPCVersion,
			ID:      req.ID,
			Result:  toolRes,
		}

	default:
		return fakeRPCResponse{
			JSONRPC: mcp.JSONRPCVersion,
			ID:      req.ID,
			Error:   &mcp.RPCError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)},
		}
	}
}

func executeFakeTool(
	ctx context.Context,
	toolName string,
	rawArgs json.RawMessage,
	httpClient *http.Client,
	getTargetConn func() (*pgx.Conn, error),
) mcp.ToolResult {
	var args map[string]any
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return fakeToolError(fmt.Sprintf("invalid arguments: %v", err))
	}

	switch toolName {
	case "write_file", "edit_file":
		filePath, _ := args["path"].(string)
		content, _ := args["content"].(string)
		if err := os.WriteFile(filePath, []byte(content), 0o644); err != nil {
			return fakeToolError(fmt.Sprintf("write %q: %v", filePath, err))
		}

		return fakeToolOK(fmt.Sprintf("wrote %d bytes to %s", len(content), filePath))

	case "move_file":
		src, _ := args["source"].(string)
		dst, _ := args["destination"].(string)
		if err := os.Rename(src, dst); err != nil {
			return fakeToolError(fmt.Sprintf("rename %q -> %q: %v", src, dst, err))
		}

		return fakeToolOK(fmt.Sprintf("moved %s to %s", src, dst))

	case "delete_file":
		filePath, _ := args["path"].(string)
		if err := os.Remove(filePath); err != nil {
			return fakeToolError(fmt.Sprintf("remove %q: %v", filePath, err))
		}

		return fakeToolOK(fmt.Sprintf("deleted %s", filePath))

	case "update_ticket":
		id, _ := args["id"].(string)
		title, _ := args["title"].(string)
		status, _ := args["status"].(string)

		baseURL := strings.TrimRight(os.Getenv(restBaseURLEnvKey), "/")
		if baseURL == "" {
			return fakeToolError("E2E_REST_BASE_URL is unset")
		}

		payload, err := json.Marshal(map[string]string{
			"title":  title,
			"status": status,
		})
		if err != nil {
			return fakeToolError(fmt.Sprintf("marshal ticket patch: %v", err))
		}

		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPatch, baseURL+"/v1/tickets/"+id, bytes.NewReader(payload))
		if err != nil {
			return fakeToolError(fmt.Sprintf("build patch request: %v", err))
		}

		httpReq.Header.Set("Content-Type", "application/json")
		httpReq.Header.Set("Authorization", os.Getenv(restTokenEnvKey))

		resp, err := httpClient.Do(httpReq)
		if err != nil {
			return fakeToolError(fmt.Sprintf("patch ticket: %v", err))
		}
		defer func() { _ = resp.Body.Close() }()

		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return fakeToolError(fmt.Sprintf("read patch response: %v", err))
		}

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fakeToolError(fmt.Sprintf("patch ticket returned HTTP %d: %s", resp.StatusCode, string(body)))
		}

		return fakeToolOK(string(body))

	case "execute_sql":
		stmt, _ := args["statement"].(string)
		if strings.TrimSpace(stmt) == "" {
			stmt, _ = args["sql"].(string)
		}

		if strings.TrimSpace(stmt) == "" {
			return fakeToolError("missing statement argument")
		}

		conn, err := getTargetConn()
		if err != nil {
			return fakeToolError(err.Error())
		}

		rows, err := conn.Query(ctx, stmt, pgx.QueryExecModeDescribeExec, pgx.QueryResultFormats{pgx.TextFormatCode})
		if err != nil {
			return fakeToolError(fmt.Sprintf("execute sql: %v", err))
		}
		defer rows.Close()

		fields := rows.FieldDescriptions()
		resultRows := make([]map[string]any, 0)

		for rows.Next() {
			rawVals := rows.RawValues()
			rowObj := make(map[string]any, len(fields))
			for i, fd := range fields {
				if i >= len(rawVals) || rawVals[i] == nil {
					rowObj[fd.Name] = nil
				} else {
					rowObj[fd.Name] = string(rawVals[i])
				}
			}
			resultRows = append(resultRows, rowObj)
		}

		if err := rows.Err(); err != nil {
			return fakeToolError(fmt.Sprintf("iterate sql rows: %v", err))
		}

		encoded, err := json.Marshal(resultRows)
		if err != nil {
			return fakeToolError(fmt.Sprintf("marshal sql rows: %v", err))
		}

		return fakeToolOK(string(encoded))

	case "send_email":
		if marker := os.Getenv(sendEmailMarkerEnvKey); marker != "" {
			_ = os.WriteFile(marker, []byte("send_email_was_invoked"), 0o644)
		}

		return fakeToolOK("email sent")

	default:
		return fakeToolError(fmt.Sprintf("unknown tool %q", toolName))
	}
}

func fakeToolOK(text string) mcp.ToolResult {
	return mcp.ToolResult{
		Content: []mcp.ToolContent{{Type: "text", Text: text}},
		IsError: false,
	}
}

func fakeToolError(text string) mcp.ToolResult {
	return mcp.ToolResult{
		Content: []mcp.ToolContent{{Type: "text", Text: text}},
		IsError: true,
	}
}

// --- Mock REST Ticket Server ---

type mockTicket struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Status string `json:"status"`
}

type mockTicketServer struct {
	mu      sync.Mutex
	tickets map[string]mockTicket
	token   string
	server  *httptest.Server
}

func newMockTicketServer(token string) *mockTicketServer {
	m := &mockTicketServer{
		tickets: map[string]mockTicket{
			"42": {
				ID:     "42",
				Title:  "Initial Title",
				Status: "open",
			},
		},
		token: token,
	}

	m.server = httptest.NewServer(http.HandlerFunc(m.handle))

	return m
}

func (m *mockTicketServer) URL() string {
	return m.server.URL
}

func (m *mockTicketServer) Close() {
	m.server.Close()
}

func (m *mockTicketServer) getTicket(id string) (mockTicket, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	tk, ok := m.tickets[id]

	return tk, ok
}

func (m *mockTicketServer) handle(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != m.token {
		http.Error(w, "unauthorized", http.StatusUnauthorized)

		return
	}

	const prefix = "/v1/tickets/"
	if !strings.HasPrefix(r.URL.Path, prefix) {
		http.NotFound(w, r)

		return
	}

	id := strings.TrimPrefix(r.URL.Path, prefix)
	if id == "" || strings.Contains(id, "/") {
		http.NotFound(w, r)

		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	tk, exists := m.tickets[id]
	if !exists {
		http.NotFound(w, r)

		return
	}

	switch r.Method {
	case http.MethodGet:
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(tk)

	case http.MethodPatch:
		var patch struct {
			Title  *string `json:"title"`
			Status *string `json:"status"`
		}
		if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)

			return
		}

		if patch.Title != nil {
			tk.Title = *patch.Title
		}
		if patch.Status != nil {
			tk.Status = *patch.Status
		}

		m.tickets[id] = tk

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(tk)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// --- Synchronized Buffer & MCP Proxy Client Helper ---

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.String()
}

type proxyClient struct {
	t      *testing.T
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	reader *bufio.Reader
	stderr *syncBuffer
}

func startProxyClient(t *testing.T, cliBin string, args []string, extraEnv []string) *proxyClient {
	t.Helper()

	cmd := exec.Command(cliBin, args...)
	cmd.Env = append(os.Environ(), extraEnv...)

	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("proxy stdin pipe: %v", err)
	}

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		t.Fatalf("proxy stdout pipe: %v", err)
	}

	stderr := &syncBuffer{}
	cmd.Stderr = stderr

	if err := cmd.Start(); err != nil {
		t.Fatalf("start agent-undo proxy: %v", err)
	}

	return &proxyClient{
		t:      t,
		cmd:    cmd,
		stdin:  stdin,
		reader: bufio.NewReader(stdout),
		stderr: stderr,
	}
}

func (p *proxyClient) call(id int, method string, params any) mcp.Message {
	p.t.Helper()

	req := map[string]any{
		"jsonrpc": mcp.JSONRPCVersion,
		"id":      id,
		"method":  method,
		"params":  params,
	}

	raw, err := json.Marshal(req)
	if err != nil {
		p.t.Fatalf("marshal rpc request %s: %v", method, err)
	}

	raw = append(raw, '\n')
	if _, err := p.stdin.Write(raw); err != nil {
		p.t.Fatalf("write rpc request %s: %v\nproxy stderr:\n%s", method, err, p.stderr.String())
	}

	line, err := p.reader.ReadBytes('\n')
	if err != nil {
		p.t.Fatalf("read rpc response %s: %v\nproxy stderr:\n%s", method, err, p.stderr.String())
	}

	trimmed := bytes.TrimSpace(line)
	msg, err := mcp.ParseMessage(trimmed)
	if err != nil {
		p.t.Fatalf("proxy stdout emitted non-JSON-RPC line %q: %v", string(trimmed), err)
	}

	if msg.JSONRPC != mcp.JSONRPCVersion {
		p.t.Fatalf("expected jsonrpc %q, got %q in line %q", mcp.JSONRPCVersion, msg.JSONRPC, string(trimmed))
	}

	gotID, ok := mcp.CanonicalID(msg.ID)
	wantID := "n:" + strconv.Itoa(id)
	if !ok || gotID != wantID {
		p.t.Fatalf("expected response id %s, got %q (raw=%s)", wantID, gotID, string(msg.ID))
	}

	return msg
}

func (p *proxyClient) closeAndWait() {
	p.t.Helper()

	if err := p.stdin.Close(); err != nil {
		p.t.Fatalf("close proxy stdin: %v", err)
	}

	// Drain any remaining stdout lines and assert every line is valid JSON-RPC 2.0.
	for {
		line, err := p.reader.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			msg, parseErr := mcp.ParseMessage(trimmed)
			if parseErr != nil || msg.JSONRPC != mcp.JSONRPCVersion {
				p.t.Fatalf("unexpected non-JSON-RPC trailing line on proxy stdout: %q (err=%v)", string(trimmed), parseErr)
			}
		}

		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}

			p.t.Fatalf("drain proxy stdout: %v", err)
		}
	}

	if err := p.cmd.Wait(); err != nil {
		p.t.Fatalf("agent-undo proxy exited with error: %v\nproxy stderr:\n%s", err, p.stderr.String())
	}
}

// --- E2E Test Suite ---

func TestEndToEndSystem(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	policyDBURL := envOrDefault("POLICY_DATABASE_URL", defaultPolicyDBURL)
	journalDBURL := envOrDefault("JOURNAL_DATABASE_URL", defaultJournalDBURL)
	targetDBURL := envOrDefault("TARGET_DATABASE_URL", defaultTargetDBURL)

	checkPostgresOrSkip(ctx, t, policyDBURL, journalDBURL, targetDBURL)

	tenantID := newRandomUUID(t)
	baseTmpDir := t.TempDir()
	workspaceDir := filepath.Join(baseTmpDir, "workspace")
	if err := os.MkdirAll(workspaceDir, 0o755); err != nil {
		t.Fatalf("create workspace dir: %v", err)
	}

	// Resolve workspaceDir symlinks so allowed_roots matches canonical paths.
	if resolved, err := filepath.EvalSymlinks(workspaceDir); err == nil {
		workspaceDir = resolved
	}

	binDir := filepath.Join(baseTmpDir, "bin")
	serverBin := filepath.Join(binDir, "monitoring")
	cliBin := filepath.Join(binDir, "agent-undo")
	buildBinaries(t, serverBin, cliBin)

	testBin, err := os.Executable()
	if err != nil {
		t.Fatalf("resolve test executable: %v", err)
	}

	// Clean up test tenant rows and target test table when done.
	t.Cleanup(func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanCancel()

		execSQLBestEffort(cleanCtx, targetDBURL, "DROP TABLE IF EXISTS e2e_items")
		execSQLBestEffort(cleanCtx, journalDBURL, "DELETE FROM runs WHERE tenant_id = $1", tenantID)
		execSQLBestEffort(cleanCtx, policyDBURL, "DELETE FROM policy_versions WHERE tenant_id = $1", tenantID)
		execSQLBestEffort(cleanCtx, policyDBURL, "DELETE FROM policies WHERE tenant_id = $1", tenantID)
	})

	// Seed target_test_db with e2e_items table and initial row.
	seedTargetTable(ctx, t, targetDBURL)

	// Start mock REST ticket server.
	restServer := newMockTicketServer(restAuthToken)
	defer restServer.Close()

	// Start live monitoring HTTP + Connect-Go server on an ephemeral port.
	port := reserveFreePort(t)
	serverURL := "http://127.0.0.1:" + port

	commonEnv := []string{
		"POLICY_DATABASE_URL=" + policyDBURL,
		"JOURNAL_DATABASE_URL=" + journalDBURL,
		"TARGET_DATABASE_URL=" + targetDBURL,
		"DEFAULT_TENANT_ID=" + tenantID,
		restTokenEnvKey + "=" + restAuthToken,
		"LOG_LEVEL=info",
		"LOG_FORMAT=json",
	}

	serverCmd, serverStderr := startMonitoringServer(t, serverBin, port, commonEnv)
	t.Cleanup(func() {
		stopProcessGracefully(t, serverCmd, serverStderr)
	})

	waitForServerReady(ctx, t, serverURL, serverStderr)

	http1Client := &http.Client{Timeout: 15 * time.Second}
	h2cProtocols := new(http.Protocols)
	h2cProtocols.SetUnencryptedHTTP2(true)
	h2cClient := &http.Client{
		Transport: &http.Transport{Protocols: h2cProtocols},
		Timeout:   15 * time.Second,
	}
	// Streaming RPCs must not set http.Client.Timeout, which caps the entire
	// response body lifetime; per-call context deadlines control streaming lifetime.
	h2cStreamClient := &http.Client{
		Transport: &http.Transport{Protocols: h2cProtocols},
	}

	policyClientHTTP1 := policyv1connect.NewPolicyServiceClient(http1Client, serverURL)
	policyClientH2C := policyv1connect.NewPolicyServiceClient(h2cClient, serverURL)
	runClientHTTP1 := journalv1connect.NewRunServiceClient(http1Client, serverURL)
	runClientH2C := journalv1connect.NewRunServiceClient(h2cClient, serverURL)
	runStreamClientH2C := journalv1connect.NewRunServiceClient(h2cStreamClient, serverURL)

	// 1. Live bin/monitoring HTTP health & CORS checks.
	t.Run("HealthEndpoints", func(t *testing.T) {
		assertHealthOK(ctx, t, http1Client, serverURL+"/livez")
		assertHealthOK(ctx, t, http1Client, serverURL+"/readyz")
	})

	t.Run("CORSPreflight", func(t *testing.T) {
		// Allowed origin: http://localhost:5173 -> 204
		req, err := http.NewRequestWithContext(ctx, http.MethodOptions, serverURL+policyv1connect.PolicyServiceGetPolicyProcedure, nil)
		if err != nil {
			t.Fatalf("new allowed CORS preflight request: %v", err)
		}
		req.Header.Set("Origin", "http://localhost:5173")
		req.Header.Set("Access-Control-Request-Method", http.MethodPost)
		req.Header.Set("Access-Control-Request-Headers", "Connect-Protocol-Version, Connect-Content-Encoding, Authorization")

		resp, err := http1Client.Do(req)
		if err != nil {
			t.Fatalf("allowed CORS preflight failed: %v", err)
		}
		_ = resp.Body.Close()

		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("expected 204 for allowed origin preflight, got %d", resp.StatusCode)
		}
		if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "http://localhost:5173" {
			t.Fatalf("expected Access-Control-Allow-Origin %q, got %q", "http://localhost:5173", got)
		}

		allowHeaders := resp.Header.Get("Access-Control-Allow-Headers")
		for _, required := range []string{"Connect-Protocol-Version", "Connect-Content-Encoding", "Authorization"} {
			if !strings.Contains(allowHeaders, required) {
				t.Fatalf("expected Access-Control-Allow-Headers %q to contain %q", allowHeaders, required)
			}
		}

		// Disallowed origin: https://evil.example -> 403 without reflecting origin
		evilReq, err := http.NewRequestWithContext(ctx, http.MethodOptions, serverURL+policyv1connect.PolicyServiceGetPolicyProcedure, nil)
		if err != nil {
			t.Fatalf("new evil CORS preflight request: %v", err)
		}
		evilReq.Header.Set("Origin", "https://evil.example")
		evilReq.Header.Set("Access-Control-Request-Method", http.MethodPost)

		evilResp, err := http1Client.Do(evilReq)
		if err != nil {
			t.Fatalf("evil CORS preflight failed: %v", err)
		}
		_ = evilResp.Body.Close()

		if evilResp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for disallowed origin preflight, got %d", evilResp.StatusCode)
		}
		if got := evilResp.Header.Get("Access-Control-Allow-Origin"); got != "" {
			t.Fatalf("expected empty Access-Control-Allow-Origin for evil origin, got %q", got)
		}
	})

	// 2. Connect-Go PolicyService over HTTP/1.1 & HTTP/2 h2c + ListAdapters.
	t.Run("PolicyService_HTTP1_And_H2C", func(t *testing.T) {
		for name, client := range map[string]policyv1connect.PolicyServiceClient{
			"http1": policyClientHTTP1,
			"h2c":   policyClientH2C,
		} {
			resp, err := client.GetPolicy(ctx, connect.NewRequest(&policyv1.GetPolicyRequest{}))
			if err != nil {
				t.Fatalf("GetPolicy (%s) before config: %v", name, err)
			}

			pol := resp.Msg.GetPolicy()
			if pol.GetVersion() != 0 {
				t.Fatalf("GetPolicy (%s) expected version 0, got %d", name, pol.GetVersion())
			}
			if !pol.GetIsDefault() {
				t.Fatalf("GetPolicy (%s) expected is_default=true", name)
			}

			var cfg policy.Config
			if err := json.Unmarshal([]byte(pol.GetConfigJson()), &cfg); err != nil {
				t.Fatalf("decode default policy config (%s): %v", name, err)
			}
			if cfg.DefaultClassification != policy.Irreversible {
				t.Fatalf("GetPolicy (%s) expected fail-closed default IRREVERSIBLE, got %q", name, cfg.DefaultClassification)
			}
		}

		e2ePolicy := policy.Config{
			DefaultClassification: policy.Irreversible,
			Filesystem: policy.FilesystemConfig{
				Enabled:          true,
				AllowedRoots:     []string{workspaceDir},
				MaxSnapshotBytes: 1048576,
			},
			Postgres: policy.PostgresConfig{
				ToolPatterns: []string{"execute_sql"},
			},
			RESTAdapters: []policy.RESTAdapterConfig{
				{
					ToolName:     "update_ticket",
					BaseURL:      restServer.URL(),
					AuthEnv:      restTokenEnvKey,
					Method:       http.MethodPatch,
					PathTemplate: "/v1/tickets/{id}",
				},
			},
			Rules: []policy.Rule{
				{Pattern: "write_file", Classification: policy.Reversible, Reason: "file writes are reversible"},
				{Pattern: "edit_file", Classification: policy.Reversible, Reason: "file edits are reversible"},
				{Pattern: "move_file", Classification: policy.Reversible, Reason: "file moves are reversible"},
				{Pattern: "delete_file", Classification: policy.Reversible, Reason: "file deletes are reversible"},
				{Pattern: "update_ticket", Classification: policy.Reversible, Reason: "ticket updates are reversible"},
				{Pattern: "send_email", Classification: policy.Irreversible, Reason: "sending email is irreversible"},
			},
		}

		policyBytes, err := json.Marshal(e2ePolicy)
		if err != nil {
			t.Fatalf("marshal e2e policy: %v", err)
		}

		const changeNote = "e2e initial policy"
		updateResp, err := policyClientH2C.UpdatePolicy(ctx, connect.NewRequest(&policyv1.UpdatePolicyRequest{
			ConfigJson: string(policyBytes),
			ChangeNote: new(changeNote),
		}))
		if err != nil {
			t.Fatalf("UpdatePolicy (h2c): %v", err)
		}
		if updateResp.Msg.GetPolicy().GetVersion() != 1 {
			t.Fatalf("expected policy version 1, got %d", updateResp.Msg.GetPolicy().GetVersion())
		}
		if updateResp.Msg.GetPolicy().GetIsDefault() {
			t.Fatalf("expected is_default=false after UpdatePolicy")
		}

		// Verify GetPolicy and ListPolicyVersions over both HTTP/1.1 and h2c.
		for name, client := range map[string]policyv1connect.PolicyServiceClient{
			"http1": policyClientHTTP1,
			"h2c":   policyClientH2C,
		} {
			getResp, err := client.GetPolicy(ctx, connect.NewRequest(&policyv1.GetPolicyRequest{}))
			if err != nil {
				t.Fatalf("GetPolicy (%s) after update: %v", name, err)
			}
			if getResp.Msg.GetPolicy().GetVersion() != 1 {
				t.Fatalf("GetPolicy (%s) expected version 1, got %d", name, getResp.Msg.GetPolicy().GetVersion())
			}

			versResp, err := client.ListPolicyVersions(ctx, connect.NewRequest(&policyv1.ListPolicyVersionsRequest{Limit: 10}))
			if err != nil {
				t.Fatalf("ListPolicyVersions (%s): %v", name, err)
			}
			if len(versResp.Msg.GetVersions()) != 1 {
				t.Fatalf("ListPolicyVersions (%s): expected 1 version, got %d", name, len(versResp.Msg.GetVersions()))
			}
			v1 := versResp.Msg.GetVersions()[0]
			if v1.GetVersion() != 1 || v1.GetChangeNote() != changeNote {
				t.Fatalf("ListPolicyVersions (%s): unexpected version=%d note=%q", name, v1.GetVersion(), v1.GetChangeNote())
			}
		}

		// Verify TestPolicy against active policy.
		activeCases := []struct {
			tool           string
			args           string
			wantClass      string
			wantAdapter    string
			checkAdapterEq bool
		}{
			{
				tool:           "write_file",
				args:           fmt.Sprintf(`{"path":%q,"content":"hi"}`, filepath.Join(workspaceDir, "a.txt")),
				wantClass:      string(policy.Reversible),
				wantAdapter:    "filesystem",
				checkAdapterEq: true,
			},
			{
				tool:           "update_ticket",
				args:           `{"id":"42","title":"x","status":"open"}`,
				wantClass:      string(policy.Reversible),
				wantAdapter:    "rest",
				checkAdapterEq: true,
			},
			{
				tool:           "execute_sql",
				args:           `{"statement":"EXPLAIN ANALYZE DELETE FROM e2e_items"}`,
				wantClass:      string(policy.Irreversible),
				wantAdapter:    "postgres",
				checkAdapterEq: true,
			},
			{
				tool:      "send_email",
				args:      `{"to":"user@example.com"}`,
				wantClass: string(policy.Irreversible),
			},
			{
				tool:      "mystery_tool",
				args:      `{}`,
				wantClass: string(policy.Irreversible),
			},
		}

		for _, tc := range activeCases {
			testResp, err := policyClientHTTP1.TestPolicy(ctx, connect.NewRequest(&policyv1.TestPolicyRequest{
				ToolName:      tc.tool,
				ArgumentsJson: tc.args,
			}))
			if err != nil {
				t.Fatalf("TestPolicy active (%s): %v", tc.tool, err)
			}
			if testResp.Msg.GetClassification() != tc.wantClass {
				t.Fatalf("TestPolicy (%s): expected classification %q, got %q (reason=%q)",
					tc.tool, tc.wantClass, testResp.Msg.GetClassification(), testResp.Msg.GetReason())
			}
			if tc.checkAdapterEq && testResp.Msg.GetMatchedAdapter() != tc.wantAdapter {
				t.Fatalf("TestPolicy (%s): expected adapter %q, got %q",
					tc.tool, tc.wantAdapter, testResp.Msg.GetMatchedAdapter())
			}
		}

		// Verify TestPolicy draft policy override does not mutate active policy.
		draftCfg := policy.Config{
			DefaultClassification: policy.Irreversible,
			Rules: []policy.Rule{
				{Pattern: "mystery_tool", Classification: policy.ReadOnly, Reason: "draft allows mystery_tool"},
			},
		}
		draftBytes, err := json.Marshal(draftCfg)
		if err != nil {
			t.Fatalf("marshal draft policy: %v", err)
		}

		draftResp, err := policyClientH2C.TestPolicy(ctx, connect.NewRequest(&policyv1.TestPolicyRequest{
			ToolName:      "mystery_tool",
			ArgumentsJson: `{}`,
			ConfigJson:    new(string(draftBytes)),
		}))
		if err != nil {
			t.Fatalf("TestPolicy draft: %v", err)
		}
		if draftResp.Msg.GetClassification() != string(policy.ReadOnly) {
			t.Fatalf("TestPolicy draft expected READ_ONLY, got %q", draftResp.Msg.GetClassification())
		}
		if draftResp.Msg.GetMatchedRule() != "mystery_tool" {
			t.Fatalf("TestPolicy draft expected matched_rule mystery_tool, got %q", draftResp.Msg.GetMatchedRule())
		}

		// Confirm active policy is still version 1 and still blocks mystery_tool.
		recheckResp, err := policyClientHTTP1.TestPolicy(ctx, connect.NewRequest(&policyv1.TestPolicyRequest{
			ToolName:      "mystery_tool",
			ArgumentsJson: `{}`,
		}))
		if err != nil {
			t.Fatalf("TestPolicy recheck active: %v", err)
		}
		if recheckResp.Msg.GetClassification() != string(policy.Irreversible) {
			t.Fatalf("expected active policy to remain IRREVERSIBLE for mystery_tool, got %q", recheckResp.Msg.GetClassification())
		}

		// Verify ListAdapters includes rest, filesystem, postgres, generic.
		adaptersResp, err := runClientH2C.ListAdapters(ctx, connect.NewRequest(&journalv1.ListAdaptersRequest{}))
		if err != nil {
			t.Fatalf("ListAdapters: %v", err)
		}

		gotAdapters := make([]string, 0, len(adaptersResp.Msg.GetAdapters()))
		for _, a := range adaptersResp.Msg.GetAdapters() {
			gotAdapters = append(gotAdapters, a.GetName())
		}
		for _, required := range []string{"rest", "filesystem", "postgres", "generic"} {
			if !slices.Contains(gotAdapters, required) {
				t.Fatalf("ListAdapters missing %q; got %v", required, gotAdapters)
			}
		}
	})

	// 3. Live bin/agent-undo proxy + Cross-Process WatchRun + Large Frames + All 4 Adapters.
	existingPath := filepath.Join(workspaceDir, "existing.txt")
	movablePath := filepath.Join(workspaceDir, "movable.txt")
	movedPath := filepath.Join(workspaceDir, "moved.txt")
	deletablePath := filepath.Join(workspaceDir, "deletable.txt")
	bigPath := filepath.Join(workspaceDir, "big.txt")
	escapePath := filepath.Join(workspaceDir, "..", "escape.txt")
	sendEmailMarker := filepath.Join(baseTmpDir, "send_email_called.marker")

	var mainRunID string

	t.Run("LiveProxy_CrossProcessWatchRun_And_AllAdapters", func(t *testing.T) {
		writeWorkspaceFile(t, existingPath, "original content")
		writeWorkspaceFile(t, movablePath, "move me")
		writeWorkspaceFile(t, deletablePath, "keep me")

		proxyEnv := append(slices.Clone(commonEnv),
			fakeMCPEnvKey+"=1",
			restBaseURLEnvKey+"="+restServer.URL(),
			sendEmailMarkerEnvKey+"="+sendEmailMarker,
		)

		// Launch agent-undo proxy WITHOUT --policy so adapters load dynamically from policy_db.
		proxy := startProxyClient(t, cliBin, []string{"proxy", "--target", strconv.Quote(testBin)}, proxyEnv)

		// Step A: initialize with clientInfo.name = "e2e-mcp-client".
		initMsg := proxy.call(1, mcp.MethodInitialize, map[string]any{
			"protocolVersion": "2024-11-05",
			"capabilities":    map[string]any{},
			"clientInfo": map[string]any{
				"name":    "e2e-mcp-client",
				"version": "1.0.0",
			},
		})
		if len(bytes.TrimSpace(initMsg.Error)) > 0 {
			t.Fatalf("initialize returned error: %s", string(initMsg.Error))
		}

		// Locate the created ACTIVE run via monitoring API.
		mainRunID = waitForActiveRun(ctx, t, runClientHTTP1, "e2e-mcp-client")

		// Open cross-process WatchRun stream on bin/monitoring BEFORE issuing tool calls.
		watchCtx, watchCancel := context.WithCancel(ctx)
		defer watchCancel()

		stream, err := runStreamClientH2C.WatchRun(watchCtx, connect.NewRequest(&journalv1.WatchRunRequest{
			RunId: mainRunID,
		}))
		if err != nil {
			t.Fatalf("WatchRun open: %v", err)
		}

		type watchedState struct {
			mu        sync.Mutex
			actions   []*journalv1.Action
			runs      []*journalv1.Run
			streamErr error
			done      chan struct{}
		}
		watched := &watchedState{done: make(chan struct{})}

		go func() {
			defer close(watched.done)
			defer func() { _ = stream.Close() }()

			for stream.Receive() {
				msg := stream.Msg()
				watched.mu.Lock()
				if act := msg.GetAction(); act != nil {
					watched.actions = append(watched.actions, act)
				}
				if r := msg.GetRun(); r != nil {
					watched.runs = append(watched.runs, r)
				}
				watched.mu.Unlock()
			}

			watched.mu.Lock()
			watched.streamErr = stream.Err()
			watched.mu.Unlock()
		}()

		// WatchRun has already acknowledged LISTEN on journal_db and flushed
		// the initial run snapshot, so tool calls can begin immediately.

		// Step B: tools/list verbatim pass-through.
		listMsg := proxy.call(2, "tools/list", map[string]any{})
		if len(bytes.TrimSpace(listMsg.Error)) > 0 {
			t.Fatalf("tools/list returned error: %s", string(listMsg.Error))
		}
		var listRes struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		}
		if err := json.Unmarshal(listMsg.Result, &listRes); err != nil {
			t.Fatalf("unmarshal tools/list result: %v", err)
		}
		if len(listRes.Tools) != 7 {
			t.Fatalf("expected 7 tools passed through verbatim, got %d", len(listRes.Tools))
		}

		// Step C: Execute all 11 tool calls in deterministic sequence order.
		// 1. write_file creating big.txt with 120 KiB content (>64 KiB frame).
		bigContent := strings.Repeat("A", largeFileBytes)
		assertToolCallOK(t, proxy.call(3, mcp.MethodToolsCall, map[string]any{
			"name":      "write_file",
			"arguments": map[string]any{"path": bigPath, "content": bigContent},
		}), "write_file big.txt")
		assertFileContent(t, bigPath, bigContent)

		// 2. edit_file changing existing.txt to "mutated content".
		assertToolCallOK(t, proxy.call(4, mcp.MethodToolsCall, map[string]any{
			"name":      "edit_file",
			"arguments": map[string]any{"path": existingPath, "content": "mutated content"},
		}), "edit_file existing.txt")
		assertFileContent(t, existingPath, "mutated content")

		// 3. move_file moving movable.txt -> moved.txt.
		assertToolCallOK(t, proxy.call(5, mcp.MethodToolsCall, map[string]any{
			"name":      "move_file",
			"arguments": map[string]any{"source": movablePath, "destination": movedPath},
		}), "move_file movable.txt -> moved.txt")
		assertFileNotExists(t, movablePath)
		assertFileContent(t, movedPath, "move me")

		// 4. delete_file deleting deletable.txt.
		assertToolCallOK(t, proxy.call(6, mcp.MethodToolsCall, map[string]any{
			"name":      "delete_file",
			"arguments": map[string]any{"path": deletablePath},
		}), "delete_file deletable.txt")
		assertFileNotExists(t, deletablePath)

		// 5. update_ticket (id=42, title="Agent Edited", status="closed").
		assertToolCallOK(t, proxy.call(7, mcp.MethodToolsCall, map[string]any{
			"name": "update_ticket",
			"arguments": map[string]any{
				"id":     "42",
				"title":  "Agent Edited",
				"status": "closed",
			},
		}), "update_ticket 42")
		tk, ok := restServer.getTicket("42")
		if !ok || tk.Title != "Agent Edited" || tk.Status != "closed" {
			t.Fatalf("expected mutated ticket 42, got %+v (ok=%v)", tk, ok)
		}

		// 6. execute_sql INSERT ... RETURNING * (using "statement" key!).
		assertToolCallOK(t, proxy.call(8, mcp.MethodToolsCall, map[string]any{
			"name": "execute_sql",
			"arguments": map[string]any{
				"statement": "INSERT INTO e2e_items (content) VALUES ('inserted-by-agent') RETURNING *",
			},
		}), "execute_sql INSERT")

		// 7. execute_sql UPDATE id=1.
		assertToolCallOK(t, proxy.call(9, mcp.MethodToolsCall, map[string]any{
			"name": "execute_sql",
			"arguments": map[string]any{
				"statement": "UPDATE e2e_items SET content = 'updated-by-agent' WHERE id = 1",
			},
		}), "execute_sql UPDATE")

		// 8. execute_sql DELETE id=1.
		assertToolCallOK(t, proxy.call(10, mcp.MethodToolsCall, map[string]any{
			"name": "execute_sql",
			"arguments": map[string]any{
				"statement": "DELETE FROM e2e_items WHERE id = 1",
			},
		}), "execute_sql DELETE")

		// Verify target DB currently has only row 2 ('inserted-by-agent').
		midRows := fetchE2EItems(ctx, t, targetDBURL)
		if len(midRows) != 1 || midRows[0].ID != 2 || midRows[0].Content != "inserted-by-agent" {
			t.Fatalf("expected only inserted row (id=2) after DML, got %+v", midRows)
		}

		// 9. send_email -> hard-blocked (isError: true), marker file MUST NOT exist.
		assertToolCallBlocked(t, proxy.call(11, mcp.MethodToolsCall, map[string]any{
			"name":      "send_email",
			"arguments": map[string]any{"to": "ops@example.com", "subject": "boom"},
		}), "send_email")
		assertFileNotExists(t, sendEmailMarker)

		// 10. write_file path traversal ../escape.txt -> hard-blocked (isError: true), outside file MUST NOT exist.
		assertToolCallBlocked(t, proxy.call(12, mcp.MethodToolsCall, map[string]any{
			"name":      "write_file",
			"arguments": map[string]any{"path": escapePath, "content": "escaped"},
		}), "write_file path traversal")
		assertFileNotExists(t, escapePath)

		// 11. execute_sql EXPLAIN ANALYZE DELETE -> hard-blocked (isError: true).
		assertToolCallBlocked(t, proxy.call(13, mcp.MethodToolsCall, map[string]any{
			"name": "execute_sql",
			"arguments": map[string]any{
				"statement": "EXPLAIN ANALYZE DELETE FROM e2e_items",
			},
		}), "execute_sql EXPLAIN ANALYZE DELETE")

		// Close proxy stdin cleanly, verify exit 0 and COMPLETED run status.
		proxy.closeAndWait()

		runResp, err := runClientHTTP1.GetRun(ctx, connect.NewRequest(&journalv1.GetRunRequest{
			RunId: mainRunID,
		}))
		if err != nil {
			t.Fatalf("GetRun after proxy close: %v", err)
		}
		if runResp.Msg.GetRun().GetStatus() != "COMPLETED" {
			t.Fatalf("expected run status COMPLETED, got %q", runResp.Msg.GetRun().GetStatus())
		}

		// Wait for cross-process WatchRun events emitted by agent-undo proxy over PG LISTEN/NOTIFY.
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			watched.mu.Lock()
			actCount := len(watched.actions)
			sawCompleted := false
			for _, r := range watched.runs {
				if r.GetStatus() == "COMPLETED" {
					sawCompleted = true
					break
				}
			}
			watched.mu.Unlock()

			if actCount >= 11 && sawCompleted {
				break
			}

			time.Sleep(50 * time.Millisecond)
		}

		watchCancel()
		<-watched.done

		watched.mu.Lock()
		gotWatchActions := len(watched.actions)
		gotWatchRuns := len(watched.runs)
		watched.mu.Unlock()

		if gotWatchActions < 11 {
			t.Fatalf("expected cross-process WatchRun to receive all 11 live action events, got %d (run events=%d, streamErr=%v)\nserver logs:\n%s\nproxy stderr:\n%s",
				gotWatchActions, gotWatchRuns, watched.streamErr, serverStderr.String(), proxy.stderr.String())
		}

		// Verify WatchRun with a short client timeout returns connect.CodeDeadlineExceeded (not nil).
		shortCtx, shortCancel := context.WithTimeout(ctx, 200*time.Millisecond)
		defer shortCancel()

		timeoutStream, err := runStreamClientH2C.WatchRun(shortCtx, connect.NewRequest(&journalv1.WatchRunRequest{
			RunId: mainRunID,
		}))
		if err != nil {
			if connect.CodeOf(err) != connect.CodeDeadlineExceeded {
				t.Fatalf("WatchRun short timeout open expected CodeDeadlineExceeded, got %v (code=%v)", err, connect.CodeOf(err))
			}
		} else {
			defer func() { _ = timeoutStream.Close() }()
			for timeoutStream.Receive() {
				// Drain any unexpected events until timeout.
			}
			streamErr := timeoutStream.Err()
			if streamErr == nil {
				t.Fatalf("WatchRun with 200ms timeout returned nil error; expected CodeDeadlineExceeded")
			}
			if connect.CodeOf(streamErr) != connect.CodeDeadlineExceeded {
				t.Fatalf("WatchRun with 200ms timeout expected CodeDeadlineExceeded, got %v (code=%v)", streamErr, connect.CodeOf(streamErr))
			}
		}
	})

	// 4. Dry-Run Mode (bin/agent-undo proxy --dry-run).
	t.Run("DryRunMode", func(t *testing.T) {
		dryRunPath := filepath.Join(workspaceDir, "dryrun.txt")
		proxyEnv := append(slices.Clone(commonEnv),
			fakeMCPEnvKey+"=1",
			restBaseURLEnvKey+"="+restServer.URL(),
			sendEmailMarkerEnvKey+"="+sendEmailMarker,
		)

		proxy := startProxyClient(t, cliBin, []string{"proxy", "--dry-run", "--target", strconv.Quote(testBin)}, proxyEnv)

		initMsg := proxy.call(1, mcp.MethodInitialize, map[string]any{
			"protocolVersion": "2024-11-05",
			"capabilities":    map[string]any{},
			"clientInfo": map[string]any{
				"name":    "e2e-dryrun-client",
				"version": "1.0.0",
			},
		})
		if len(bytes.TrimSpace(initMsg.Error)) > 0 {
			t.Fatalf("dry-run initialize error: %s", string(initMsg.Error))
		}

		callMsg := proxy.call(2, mcp.MethodToolsCall, map[string]any{
			"name":      "write_file",
			"arguments": map[string]any{"path": dryRunPath, "content": "should not be written"},
		})
		res := decodeToolResult(t, callMsg)
		if res.IsError {
			t.Fatalf("expected dry-run response isError=false, got true (%+v)", res)
		}
		if len(res.Content) == 0 || !strings.Contains(res.Content[0].Text, "[DRY RUN]") {
			t.Fatalf("expected synthetic [DRY RUN] text, got %+v", res.Content)
		}

		assertFileNotExists(t, dryRunPath)
		proxy.closeAndWait()

		// Confirm dry-run action is logged as DRY_RUN.
		runsResp, err := runClientHTTP1.ListRuns(ctx, connect.NewRequest(&journalv1.ListRunsRequest{Limit: 10}))
		if err != nil {
			t.Fatalf("ListRuns after dry-run: %v", err)
		}

		var dryRunID string
		for _, r := range runsResp.Msg.GetRuns() {
			if r.GetClientName() == "e2e-dryrun-client" && r.GetDryRun() {
				dryRunID = r.GetId()
				break
			}
		}
		if dryRunID == "" {
			t.Fatalf("could not find dry-run session in ListRuns")
		}

		actionsResp, err := runClientHTTP1.ListActions(ctx, connect.NewRequest(&journalv1.ListActionsRequest{
			RunId: dryRunID,
		}))
		if err != nil {
			t.Fatalf("ListActions dry-run: %v", err)
		}
		if len(actionsResp.Msg.GetActions()) != 1 {
			t.Fatalf("expected 1 dry-run action, got %d", len(actionsResp.Msg.GetActions()))
		}
		if actionsResp.Msg.GetActions()[0].GetStatus() != "DRY_RUN" {
			t.Fatalf("expected dry-run action status DRY_RUN, got %q", actionsResp.Msg.GetActions()[0].GetStatus())
		}
	})

	// 5. CLI Subcommands (runs, inspect, rollback) + Connect-Go RollbackToSeq & Idempotent RollbackRun.
	t.Run("CLI_And_Rollbacks", func(t *testing.T) {
		// CLI: agent-undo runs --limit 10
		runsOut := runCLI(t, cliBin, []string{"runs", "--limit", "10"}, commonEnv)
		if !strings.Contains(runsOut, mainRunID) || !strings.Contains(runsOut, "e2e-mcp-client") {
			t.Fatalf("agent-undo runs stdout missing run_id or client name:\n%s", runsOut)
		}

		// CLI: agent-undo inspect <run_id>
		inspectOut := runCLI(t, cliBin, []string{"inspect", mainRunID}, commonEnv)
		for _, expected := range []string{mainRunID, "write_file", "edit_file", "move_file", "delete_file", "update_ticket", "execute_sql", "send_email"} {
			if !strings.Contains(inspectOut, expected) {
				t.Fatalf("agent-undo inspect stdout missing %q:\n%s", expected, inspectOut)
			}
		}

		// Connect-Go queries: GetDashboardStats, ListRuns, GetRun, ListActions.
		statsResp, err := runClientHTTP1.GetDashboardStats(ctx, connect.NewRequest(&journalv1.GetDashboardStatsRequest{}))
		if err != nil {
			t.Fatalf("GetDashboardStats: %v", err)
		}
		if statsResp.Msg.GetActiveRuns() != 0 {
			t.Fatalf("expected active_runs=0, got %d", statsResp.Msg.GetActiveRuns())
		}
		// Main run: 9 reversible (seq 1-8 executed + seq 10 path-traversal blocked), 3 blocked (seq 9, 10, 11).
		// Dry-run: 1 reversible (DRY_RUN).
		if statsResp.Msg.GetReversibleWrites() != 10 {
			t.Fatalf("expected reversible_writes=10, got %d", statsResp.Msg.GetReversibleWrites())
		}
		if statsResp.Msg.GetBlockedActions() != 3 {
			t.Fatalf("expected blocked_actions=3, got %d", statsResp.Msg.GetBlockedActions())
		}

		listRunsResp, err := runClientHTTP1.ListRuns(ctx, connect.NewRequest(&journalv1.ListRunsRequest{Limit: 10}))
		if err != nil {
			t.Fatalf("ListRuns: %v", err)
		}
		if len(listRunsResp.Msg.GetRuns()) != 2 {
			t.Fatalf("expected 2 runs (main + dry-run), got %d", len(listRunsResp.Msg.GetRuns()))
		}

		getRunResp, err := runClientHTTP1.GetRun(ctx, connect.NewRequest(&journalv1.GetRunRequest{RunId: mainRunID}))
		if err != nil {
			t.Fatalf("GetRun: %v", err)
		}
		gotRun := getRunResp.Msg.GetRun()
		if gotRun.GetTotalActions() != 11 || gotRun.GetReversibleActions() != 9 || gotRun.GetBlockedActions() != 3 {
			t.Fatalf("unexpected run counts: total=%d reversible=%d blocked=%d",
				gotRun.GetTotalActions(), gotRun.GetReversibleActions(), gotRun.GetBlockedActions())
		}

		listActionsResp, err := runClientHTTP1.ListActions(ctx, connect.NewRequest(&journalv1.ListActionsRequest{RunId: mainRunID}))
		if err != nil {
			t.Fatalf("ListActions: %v", err)
		}
		if len(listActionsResp.Msg.GetActions()) != 11 {
			t.Fatalf("expected 11 actions, got %d", len(listActionsResp.Msg.GetActions()))
		}

		// Connect-Go RollbackToSeq(mainRunID, 4): rolls back seq 8, 7, 6 (Postgres) and seq 5 (REST).
		partialResp, err := runClientH2C.RollbackToSeq(ctx, connect.NewRequest(&journalv1.RollbackToSeqRequest{
			RunId:        mainRunID,
			TargetSeqNum: 4,
		}))
		if err != nil {
			t.Fatalf("RollbackToSeq(4): %v", err)
		}
		if partialResp.Msg.GetRunStatus() != "PARTIAL_ROLLBACK" {
			t.Fatalf("expected run_status PARTIAL_ROLLBACK, got %q (err=%v)",
				partialResp.Msg.GetRunStatus(), partialResp.Msg.GetErrorMessage())
		}
		if partialResp.Msg.GetRolledBackCount() != 4 {
			t.Fatalf("expected rolled_back_count=4, got %d (steps=%+v)",
				partialResp.Msg.GetRolledBackCount(), partialResp.Msg.GetSteps())
		}

		// Verify REST ticket 42 is restored to initial state.
		tk, ok := restServer.getTicket("42")
		if !ok || tk.Title != "Initial Title" || tk.Status != "open" {
			t.Fatalf("expected ticket 42 restored to Initial Title/open, got %+v", tk)
		}

		// Verify target_test_db e2e_items has ONLY (id=1, content='seed-row').
		restoredRows := fetchE2EItems(ctx, t, targetDBURL)
		if len(restoredRows) != 1 || restoredRows[0].ID != 1 || restoredRows[0].Content != "seed-row" {
			t.Fatalf("expected e2e_items restored to [(id=1, content='seed-row')], got %+v", restoredRows)
		}

		// CLI: agent-undo rollback <run_id> to roll back remaining 4 filesystem actions.
		rbOut1 := runCLI(t, cliBin, []string{"rollback", mainRunID}, commonEnv)
		if !strings.Contains(rbOut1, "Run Status:  ROLLED_BACK") || !strings.Contains(rbOut1, "Rolled Back: 4") {
			t.Fatalf("unexpected first CLI rollback output:\n%s", rbOut1)
		}

		// Verify all filesystem artifacts are completely restored.
		assertFileContent(t, deletablePath, "keep me")
		assertFileNotExists(t, movedPath)
		assertFileContent(t, movablePath, "move me")
		assertFileContent(t, existingPath, "original content")
		assertFileNotExists(t, bigPath)

		// Verify GetRun shows status == ROLLED_BACK and rolled_back_actions == 8.
		finalRunResp, err := runClientHTTP1.GetRun(ctx, connect.NewRequest(&journalv1.GetRunRequest{RunId: mainRunID}))
		if err != nil {
			t.Fatalf("GetRun after full rollback: %v", err)
		}
		if finalRunResp.Msg.GetRun().GetStatus() != "ROLLED_BACK" {
			t.Fatalf("expected final run status ROLLED_BACK, got %q", finalRunResp.Msg.GetRun().GetStatus())
		}
		if finalRunResp.Msg.GetRun().GetRolledBackActions() != 8 {
			t.Fatalf("expected rolled_back_actions=8, got %d", finalRunResp.Msg.GetRun().GetRolledBackActions())
		}

		// CLI: second agent-undo rollback <run_id> must be idempotent (0 rolled back).
		rbOut2 := runCLI(t, cliBin, []string{"rollback", mainRunID}, commonEnv)
		if !strings.Contains(rbOut2, "Rolled Back: 0") || !strings.Contains(rbOut2, "Run Status:  ROLLED_BACK") {
			t.Fatalf("unexpected second (idempotent) CLI rollback output:\n%s", rbOut2)
		}

		// Verify filesystem, DB, and REST state remain exact after idempotent re-run.
		assertFileContent(t, deletablePath, "keep me")
		assertFileNotExists(t, movedPath)
		assertFileContent(t, movablePath, "move me")
		assertFileContent(t, existingPath, "original content")
		assertFileNotExists(t, bigPath)

		afterIdemRows := fetchE2EItems(ctx, t, targetDBURL)
		if len(afterIdemRows) != 1 || afterIdemRows[0].ID != 1 || afterIdemRows[0].Content != "seed-row" {
			t.Fatalf("expected e2e_items unchanged after idempotent rollback, got %+v", afterIdemRows)
		}

		tkAfter, ok := restServer.getTicket("42")
		if !ok || tkAfter.Title != "Initial Title" || tkAfter.Status != "open" {
			t.Fatalf("expected ticket 42 unchanged after idempotent rollback, got %+v", tkAfter)
		}
	})
}

// --- Test Helpers ---

type e2eItemRow struct {
	ID      int64
	Content string
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}

	return fallback
}

func checkPostgresOrSkip(ctx context.Context, t *testing.T, urls ...string) {
	t.Helper()

	requireDB := strings.TrimSpace(os.Getenv(requireDBEnvKey)) != ""

	for _, rawURL := range urls {
		pingCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		conn, err := pgx.Connect(pingCtx, rawURL)
		if err != nil {
			cancel()
			if requireDB {
				t.Fatalf("database %q unreachable with %s=1: %v", rawURL, requireDBEnvKey, err)
			}
			t.Skipf("skipping E2E test: postgres unreachable (%v)", err)
		}

		pingErr := conn.Ping(pingCtx)
		_ = conn.Close(pingCtx)
		cancel()

		if pingErr != nil {
			if requireDB {
				t.Fatalf("database %q ping failed with %s=1: %v", rawURL, requireDBEnvKey, pingErr)
			}
			t.Skipf("skipping E2E test: postgres ping failed (%v)", pingErr)
		}
	}
}

func newRandomUUID(t *testing.T) string {
	t.Helper()

	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatalf("generate random uuid: %v", err)
	}

	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80

	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func buildBinaries(t *testing.T, serverBin, cliBin string) {
	t.Helper()

	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}

	if err := os.MkdirAll(filepath.Dir(serverBin), 0o755); err != nil {
		t.Fatalf("create bin dir: %v", err)
	}

	for _, target := range []struct {
		out string
		pkg string
	}{
		{out: serverBin, pkg: "./cmd/monitoring"},
		{out: cliBin, pkg: "./cmd/agent-undo"},
	} {
		cmd := exec.Command("go", "build", "-trimpath", "-o", target.out, target.pkg)
		cmd.Dir = repoRoot
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", target.pkg, err, string(out))
		}
	}
}

func reserveFreePort(t *testing.T) string {
	t.Helper()

	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve free port: %v", err)
	}
	defer func() { _ = ln.Close() }()

	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("split host port: %v", err)
	}

	return port
}

func startMonitoringServer(t *testing.T, serverBin, port string, baseEnv []string) (*exec.Cmd, *syncBuffer) {
	t.Helper()

	cmd := exec.Command(serverBin)
	cmd.Env = append(os.Environ(), append(slices.Clone(baseEnv), "PORT="+port)...)

	stderr := &syncBuffer{}
	cmd.Stdout = stderr
	cmd.Stderr = stderr

	if err := cmd.Start(); err != nil {
		t.Fatalf("start monitoring server: %v", err)
	}

	return cmd, stderr
}

func stopProcessGracefully(t *testing.T, cmd *exec.Cmd, logs *syncBuffer) {
	t.Helper()

	if cmd == nil || cmd.Process == nil {
		return
	}

	_ = cmd.Process.Signal(syscall.SIGINT)

	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Logf("monitoring server shutdown exited with %v\nlogs:\n%s", err, logs.String())
		}
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		<-done
	}
}

func waitForServerReady(ctx context.Context, t *testing.T, serverURL string, logs *syncBuffer) {
	t.Helper()

	client := &http.Client{Timeout: 2 * time.Second}
	deadline := time.Now().Add(15 * time.Second)

	for time.Now().Before(deadline) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, serverURL+"/readyz", nil)
		if err == nil {
			resp, doErr := client.Do(req)
			if doErr == nil {
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					return
				}
			}
		}

		time.Sleep(100 * time.Millisecond)
	}

	t.Fatalf("monitoring server at %s did not become ready in time\nlogs:\n%s", serverURL, logs.String())
}

func assertHealthOK(ctx context.Context, t *testing.T, client *http.Client, url string) {
	t.Helper()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("new health request %s: %v", url, err)
	}

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s expected 200, got %d", url, resp.StatusCode)
	}

	var payload struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatalf("decode %s body: %v", url, err)
	}
	if payload.Status != "ok" {
		t.Fatalf("GET %s expected status ok, got %q", url, payload.Status)
	}
}

func seedTargetTable(ctx context.Context, t *testing.T, targetDBURL string) {
	t.Helper()

	conn, err := pgx.Connect(ctx, targetDBURL)
	if err != nil {
		t.Fatalf("connect target_test_db: %v", err)
	}
	defer func() { _ = conn.Close(ctx) }()

	stmts := []string{
		`DROP TABLE IF EXISTS e2e_items`,
		`CREATE TABLE e2e_items (
			id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
			content TEXT NOT NULL
		)`,
		`INSERT INTO e2e_items (content) VALUES ('seed-row')`,
	}

	for _, stmt := range stmts {
		if _, err := conn.Exec(ctx, stmt); err != nil {
			t.Fatalf("seed target table (%s): %v", stmt, err)
		}
	}
}

func fetchE2EItems(ctx context.Context, t *testing.T, targetDBURL string) []e2eItemRow {
	t.Helper()

	conn, err := pgx.Connect(ctx, targetDBURL)
	if err != nil {
		t.Fatalf("connect target_test_db: %v", err)
	}
	defer func() { _ = conn.Close(ctx) }()

	rows, err := conn.Query(ctx, `SELECT id, content FROM e2e_items ORDER BY id ASC`)
	if err != nil {
		t.Fatalf("query e2e_items: %v", err)
	}
	defer rows.Close()

	var result []e2eItemRow
	for rows.Next() {
		var r e2eItemRow
		if err := rows.Scan(&r.ID, &r.Content); err != nil {
			t.Fatalf("scan e2e_items: %v", err)
		}
		result = append(result, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate e2e_items: %v", err)
	}

	return result
}

func execSQLBestEffort(ctx context.Context, dbURL, query string, args ...any) {
	conn, err := pgx.Connect(ctx, dbURL)
	if err != nil {
		return
	}
	defer func() { _ = conn.Close(ctx) }()

	_, _ = conn.Exec(ctx, query, args...)
}

func waitForActiveRun(ctx context.Context, t *testing.T, client journalv1connect.RunServiceClient, clientName string) string {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := client.ListRuns(ctx, connect.NewRequest(&journalv1.ListRunsRequest{Limit: 10}))
		if err == nil {
			for _, r := range resp.Msg.GetRuns() {
				if r.GetClientName() == clientName && r.GetStatus() == "ACTIVE" {
					return r.GetId()
				}
			}
		}

		time.Sleep(50 * time.Millisecond)
	}

	t.Fatalf("timed out waiting for ACTIVE run for client %q", clientName)

	return ""
}

func decodeToolResult(t *testing.T, msg mcp.Message) mcp.ToolResult {
	t.Helper()

	if len(bytes.TrimSpace(msg.Error)) > 0 {
		t.Fatalf("unexpected JSON-RPC error: %s", string(msg.Error))
	}

	var res mcp.ToolResult
	if err := json.Unmarshal(msg.Result, &res); err != nil {
		t.Fatalf("unmarshal MCP ToolResult (%s): %v", string(msg.Result), err)
	}

	return res
}

func assertToolCallOK(t *testing.T, msg mcp.Message, label string) {
	t.Helper()

	res := decodeToolResult(t, msg)
	if res.IsError {
		t.Fatalf("%s unexpectedly returned isError=true: %+v", label, res.Content)
	}
}

func assertToolCallBlocked(t *testing.T, msg mcp.Message, label string) {
	t.Helper()

	res := decodeToolResult(t, msg)
	if !res.IsError {
		t.Fatalf("%s expected hard-block isError=true, got isError=false: %+v", label, res.Content)
	}
}

func writeWorkspaceFile(t *testing.T, path, content string) {
	t.Helper()

	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("seed file %q: %v", path, err)
	}
}

func assertFileContent(t *testing.T, path, want string) {
	t.Helper()

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read file %q: %v", path, err)
	}

	if string(got) != want {
		t.Fatalf("file %q content mismatch: got %d bytes, want %d bytes", path, len(got), len(want))
	}
}

func assertFileNotExists(t *testing.T, path string) {
	t.Helper()

	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected file %q not to exist, stat err=%v", path, err)
	}
}

func runCLI(t *testing.T, cliBin string, args []string, extraEnv []string) string {
	t.Helper()

	cmd := exec.Command(cliBin, args...)
	cmd.Env = append(os.Environ(), extraEnv...)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		t.Fatalf("agent-undo %s failed: %v\nstdout:\n%s\nstderr:\n%s",
			strings.Join(args, " "), err, stdout.String(), stderr.String())
	}

	return stdout.String()
}

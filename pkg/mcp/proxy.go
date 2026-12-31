package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/firstaxel/monitoring/pkg/service"
)

const (
	completeRunTimeout = 5 * time.Second
	cmdWaitDelay       = 5 * time.Second
)

// Interceptor defines the run lifecycle and tool call interception operations
// required by Proxy. *service.JournalService satisfies this interface.
type Interceptor interface {
	StartRun(ctx context.Context, req service.StartRunRequest) (service.Run, error)
	CompleteRun(ctx context.Context, tenantID, runID string) (service.Run, error)
	InterceptCall(ctx context.Context, req service.InterceptRequest, forwardFn service.ForwardFunc) (service.InterceptResult, error)
}

var _ Interceptor = (*service.JournalService)(nil)

// ProxyConfig configures a transparent JSON-RPC 2.0 stdio MCP proxy.
type ProxyConfig struct {
	TenantID      string
	ClientName    string
	TargetCommand string
	TargetArgs    []string
	DryRun        bool
	Stdin         io.Reader
	Stdout        io.Writer
	Stderr        io.Writer
}

// Proxy transparently forwards JSON-RPC 2.0 stdio MCP traffic between an
// upstream client and a downstream MCP server while intercepting tools/call
// requests through an Interceptor.
type Proxy struct {
	interceptor Interceptor
	cfg         ProxyConfig
}

// NewProxy creates a Proxy using interceptor and cfg. Nil Stdin, Stdout, and
// Stderr fields default to os.Stdin, os.Stdout, and os.Stderr respectively.
func NewProxy(interceptor Interceptor, cfg ProxyConfig) *Proxy {
	if cfg.Stdin == nil {
		cfg.Stdin = os.Stdin
	}

	if cfg.Stdout == nil {
		cfg.Stdout = os.Stdout
	}

	if cfg.Stderr == nil {
		cfg.Stderr = os.Stderr
	}

	cfg.TargetArgs = slices.Clone(cfg.TargetArgs)

	return &Proxy{
		interceptor: interceptor,
		cfg:         cfg,
	}
}

type readFrameResult struct {
	line []byte
	err  error
}

type proxySession struct {
	interceptor          Interceptor
	cfg                  ProxyConfig
	targetCommandDisplay string

	downMu          sync.Mutex
	downStdin       io.WriteCloser
	downStdinClosed bool

	upMu sync.Mutex

	pendingMu sync.Mutex
	pending   map[string]chan []byte

	runMu             sync.Mutex
	runID             string
	sniffedClientName string

	downstreamClosed chan struct{}
	inFlightWG       sync.WaitGroup
}

// Run spawns the downstream MCP server and proxies JSON-RPC 2.0 stdio frames
// until upstream reaches EOF, the downstream process exits, or ctx is canceled.
func (p *Proxy) Run(ctx context.Context) error {
	if p.interceptor == nil {
		return errors.New("mcp proxy interceptor is required")
	}

	bin, args, displayCmd, err := resolveTargetCommand(p.cfg.TargetCommand, p.cfg.TargetArgs)
	if err != nil {
		return err
	}

	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stderr = p.cfg.Stderr
	cmd.WaitDelay = cmdWaitDelay

	downStdin, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("create downstream stdin pipe: %w", err)
	}

	downStdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = downStdin.Close()
		return fmt.Errorf("create downstream stdout pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start downstream mcp server %q: %w", bin, err)
	}

	slog.InfoContext(ctx, "started downstream mcp server",
		slog.String("target_command", displayCmd),
		slog.Bool("dry_run", p.cfg.DryRun),
	)

	sess := &proxySession{
		interceptor:          p.interceptor,
		cfg:                  p.cfg,
		targetCommandDisplay: displayCmd,
		downStdin:            downStdin,
		pending:              make(map[string]chan []byte),
		downstreamClosed:     make(chan struct{}),
	}

	var downReadErr error
	go func() {
		defer close(sess.downstreamClosed)
		downReadErr = sess.readDownstreamLoop(ctx, downStdout)
	}()

	upFrames := make(chan readFrameResult)
	upStop := make(chan struct{})
	defer close(upStop)

	go func() {
		reader := bufio.NewReader(p.cfg.Stdin)
		for {
			line, readErr := reader.ReadBytes('\n')
			select {
			case upFrames <- readFrameResult{line: line, err: readErr}:
			case <-upStop:
				return
			}

			if readErr != nil {
				return
			}
		}
	}()

	workCtx, cancelWork := context.WithCancel(ctx)
	defer cancelWork()

	var (
		upReadErr   error
		upstreamEOF bool
	)

loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case <-sess.downstreamClosed:
			break loop
		case res := <-upFrames:
			if len(res.line) > 0 {
				sess.handleUpstreamFrame(workCtx, res.line)
			}

			if res.err != nil {
				if errors.Is(res.err, io.EOF) {
					upstreamEOF = true
				} else {
					upReadErr = res.err
				}

				break loop
			}
		}
	}

	if upstreamEOF && ctx.Err() == nil {
		// Allow in-flight tools/call handlers to finish sending requests and
		// receiving responses before signaling EOF to the downstream server.
		sess.inFlightWG.Wait()
		sess.closeDownstreamStdin()
	} else {
		if ctx.Err() != nil {
			cancelWork()
		}

		sess.closeDownstreamStdin()
		sess.inFlightWG.Wait()
	}

	// Wait for the downstream stdout reader to finish draining before cmd.Wait.
	// Bound the wait after cancellation so a detached grandchild holding stdout
	// open cannot hang Proxy.Run indefinitely.
	if ctx.Err() != nil {
		timer := time.NewTimer(cmdWaitDelay)
		select {
		case <-sess.downstreamClosed:
			timer.Stop()
		case <-timer.C:
			_ = downStdout.Close()
			select {
			case <-sess.downstreamClosed:
			case <-time.After(time.Second):
			}
		}
	} else {
		<-sess.downstreamClosed
	}

	waitErr := cmd.Wait()
	sess.completeRun(ctx)

	if ctx.Err() != nil {
		return ctx.Err()
	}

	if upReadErr != nil {
		return fmt.Errorf("read upstream stdin: %w", upReadErr)
	}

	if waitErr != nil {
		return fmt.Errorf("downstream mcp server exited: %w", waitErr)
	}

	if downReadErr != nil {
		return fmt.Errorf("read downstream stdout: %w", downReadErr)
	}

	return nil
}

func (s *proxySession) readDownstreamLoop(ctx context.Context, r io.Reader) error {
	reader := bufio.NewReader(r)

	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			s.handleDownstreamFrame(ctx, line)
		}

		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}

			return err
		}
	}
}

func (s *proxySession) handleUpstreamFrame(ctx context.Context, raw []byte) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return
	}

	frame := bytes.Clone(raw)

	msg, err := ParseMessage(trimmed)
	if err != nil {
		slog.WarnContext(ctx, "forwarding unparseable upstream frame verbatim",
			slog.Any("error", err),
		)
		s.forwardUpstreamRaw(ctx, frame)

		return
	}

	switch msg.Method {
	case MethodInitialize:
		clientName := ParseInitializeClientName(msg.Params)
		if _, startErr := s.ensureRun(ctx, clientName); startErr != nil {
			slog.ErrorContext(ctx, "failed to start run on initialize",
				slog.String("client_name", clientName),
				slog.Any("error", startErr),
			)
		}

		s.forwardUpstreamRaw(ctx, frame)

	case MethodToolsCall:
		s.inFlightWG.Add(1)
		go func() {
			defer s.inFlightWG.Done()
			s.handleToolCall(ctx, frame, msg)
		}()

	default:
		s.forwardUpstreamRaw(ctx, frame)
	}
}

func (s *proxySession) handleDownstreamFrame(ctx context.Context, raw []byte) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return
	}

	frame := bytes.Clone(raw)

	msg, err := ParseMessage(trimmed)
	if err == nil && msg.IsResponse() {
		if canonID, ok := CanonicalID(msg.ID); ok {
			if ch := s.takePending(canonID); ch != nil {
				ch <- frame
				return
			}
		}
	}

	if writeErr := s.writeUpstream(frame); writeErr != nil {
		slog.WarnContext(ctx, "failed to write downstream frame to upstream",
			slog.Any("error", writeErr),
		)
	}
}

func (s *proxySession) handleToolCall(ctx context.Context, rawFrame []byte, msg Message) {
	hasID := msg.HasID()

	params, err := ParseToolCallParams(msg.Params)
	if err != nil {
		slog.WarnContext(ctx, "invalid tools/call params",
			slog.Any("error", err),
		)

		if hasID {
			s.writeErrorResponse(ctx, msg.ID, JSONRPCInvalidParamsCode, err.Error())
		}

		return
	}

	runID, err := s.ensureRun(ctx, "")
	if err != nil {
		slog.ErrorContext(ctx, "failed to ensure monitoring run for tools/call",
			slog.String("tool_name", params.Name),
			slog.Any("error", err),
		)

		if hasID {
			s.writeErrorResponse(ctx, msg.ID, JSONRPCInternalErrorCode, "failed to start monitoring run")
		}

		return
	}

	var (
		canonID            string
		rawDownstreamFrame []byte
	)

	if hasID {
		var ok bool
		canonID, ok = CanonicalID(msg.ID)
		if !ok {
			s.writeErrorResponse(ctx, msg.ID, JSONRPCInvalidParamsCode, "invalid json-rpc request id")
			return
		}
	}

	forwardFn := func(fwdCtx context.Context) (json.RawMessage, error) {
		if !hasID {
			if writeErr := s.writeDownstream(rawFrame); writeErr != nil {
				return nil, fmt.Errorf("write downstream notification: %w", writeErr)
			}

			return nil, nil
		}

		respCh, regErr := s.registerPending(canonID)
		if regErr != nil {
			return nil, regErr
		}
		defer s.unregisterPending(canonID, respCh)

		if writeErr := s.writeDownstream(rawFrame); writeErr != nil {
			return nil, fmt.Errorf("write downstream request: %w", writeErr)
		}

		select {
		case respFrame := <-respCh:
			rawDownstreamFrame = respFrame
			return ParseToolCallResponse(respFrame)
		case <-s.downstreamClosed:
			// Check whether a final response arrived just before EOF closed the channel.
			select {
			case respFrame := <-respCh:
				rawDownstreamFrame = respFrame
				return ParseToolCallResponse(respFrame)
			default:
				return nil, errors.New("downstream mcp server exited before responding")
			}
		case <-fwdCtx.Done():
			return nil, fmt.Errorf("await downstream response: %w", fwdCtx.Err())
		}
	}

	result, err := s.interceptor.InterceptCall(ctx, service.InterceptRequest{
		TenantID:  s.cfg.TenantID,
		RunID:     runID,
		ToolName:  params.Name,
		Arguments: params.Arguments,
		DryRun:    s.cfg.DryRun,
	}, forwardFn)

	if !hasID {
		if err != nil {
			slog.ErrorContext(ctx, "intercept tools/call notification failed",
				slog.String("run_id", runID),
				slog.String("tool_name", params.Name),
				slog.Any("error", err),
			)
		}

		return
	}

	if err != nil {
		slog.ErrorContext(ctx, "intercept tools/call failed",
			slog.String("run_id", runID),
			slog.String("tool_name", params.Name),
			slog.Any("error", err),
		)
		s.writeErrorResponse(ctx, msg.ID, JSONRPCInternalErrorCode, err.Error())

		return
	}

	switch {
	case result.Blocked:
		resp, buildErr := BuildBlockedResponse(msg.ID, params.Name, result.Reason)
		if buildErr != nil {
			slog.ErrorContext(ctx, "failed to build blocked response",
				slog.String("tool_name", params.Name),
				slog.Any("error", buildErr),
			)
			s.writeErrorResponse(ctx, msg.ID, JSONRPCInternalErrorCode, "failed to build blocked response")

			return
		}

		if writeErr := s.writeUpstream(resp); writeErr != nil {
			slog.WarnContext(ctx, "failed to write blocked response to upstream",
				slog.String("tool_name", params.Name),
				slog.Any("error", writeErr),
			)
		}

	case result.DryRun:
		resp, buildErr := BuildDryRunResponse(msg.ID, params.Name, result.Reason)
		if buildErr != nil {
			slog.ErrorContext(ctx, "failed to build dry-run response",
				slog.String("tool_name", params.Name),
				slog.Any("error", buildErr),
			)
			s.writeErrorResponse(ctx, msg.ID, JSONRPCInternalErrorCode, "failed to build dry-run response")

			return
		}

		if writeErr := s.writeUpstream(resp); writeErr != nil {
			slog.WarnContext(ctx, "failed to write dry-run response to upstream",
				slog.String("tool_name", params.Name),
				slog.Any("error", writeErr),
			)
		}

	case len(rawDownstreamFrame) > 0:
		if writeErr := s.writeUpstream(rawDownstreamFrame); writeErr != nil {
			slog.WarnContext(ctx, "failed to write downstream tool response to upstream",
				slog.String("tool_name", params.Name),
				slog.Any("error", writeErr),
			)
		}

	default:
		errMsg := "downstream tool call failed"
		if result.ForwardErr != nil {
			errMsg = result.ForwardErr.Error()
		} else if strings.TrimSpace(result.Reason) != "" {
			errMsg = result.Reason
		}

		s.writeErrorResponse(ctx, msg.ID, JSONRPCInternalErrorCode, errMsg)
	}
}

func (s *proxySession) ensureRun(ctx context.Context, sniffedClientName string) (string, error) {
	s.runMu.Lock()
	defer s.runMu.Unlock()

	if trimmed := strings.TrimSpace(sniffedClientName); trimmed != "" {
		s.sniffedClientName = trimmed
	}

	if s.runID != "" {
		return s.runID, nil
	}

	clientName := strings.TrimSpace(s.cfg.ClientName)
	if clientName == "" {
		clientName = s.sniffedClientName
	}

	run, err := s.interceptor.StartRun(ctx, service.StartRunRequest{
		TenantID:      s.cfg.TenantID,
		ClientName:    clientName,
		TargetCommand: s.targetCommandDisplay,
		DryRun:        s.cfg.DryRun,
	})
	if err != nil {
		return "", fmt.Errorf("start run: %w", err)
	}

	s.runID = run.ID

	return s.runID, nil
}

func (s *proxySession) completeRun(ctx context.Context) {
	s.runMu.Lock()
	runID := s.runID
	s.runMu.Unlock()

	if runID == "" {
		return
	}

	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), completeRunTimeout)
	defer cancel()

	if _, err := s.interceptor.CompleteRun(cleanupCtx, s.cfg.TenantID, runID); err != nil {
		slog.WarnContext(cleanupCtx, "failed to complete monitoring run",
			slog.String("run_id", runID),
			slog.String("tenant_id", s.cfg.TenantID),
			slog.Any("error", err),
		)
	}
}

func (s *proxySession) registerPending(key string) (chan []byte, error) {
	s.pendingMu.Lock()
	defer s.pendingMu.Unlock()

	if _, exists := s.pending[key]; exists {
		return nil, fmt.Errorf("duplicate in-flight json-rpc request id %q", key)
	}

	ch := make(chan []byte, 1)
	s.pending[key] = ch

	return ch, nil
}

func (s *proxySession) takePending(key string) chan []byte {
	s.pendingMu.Lock()
	defer s.pendingMu.Unlock()

	ch, ok := s.pending[key]
	if !ok {
		return nil
	}

	delete(s.pending, key)

	return ch
}

func (s *proxySession) unregisterPending(key string, ch chan []byte) {
	s.pendingMu.Lock()
	defer s.pendingMu.Unlock()

	if current, ok := s.pending[key]; ok && current == ch {
		delete(s.pending, key)
	}
}

func (s *proxySession) forwardUpstreamRaw(ctx context.Context, frame []byte) {
	if err := s.writeDownstream(frame); err != nil {
		slog.WarnContext(ctx, "failed to forward upstream frame to downstream",
			slog.Any("error", err),
		)
	}
}

func (s *proxySession) writeDownstream(frame []byte) error {
	trimmed := bytes.TrimRight(frame, "\r\n")
	if len(trimmed) == 0 {
		return nil
	}

	s.downMu.Lock()
	defer s.downMu.Unlock()

	if s.downStdinClosed {
		return io.ErrClosedPipe
	}

	if _, err := s.downStdin.Write(trimmed); err != nil {
		return err
	}

	_, err := s.downStdin.Write([]byte{'\n'})

	return err
}

func (s *proxySession) closeDownstreamStdin() {
	s.downMu.Lock()
	defer s.downMu.Unlock()

	if s.downStdinClosed {
		return
	}

	s.downStdinClosed = true
	_ = s.downStdin.Close()
}

func (s *proxySession) writeUpstream(frame []byte) error {
	trimmed := bytes.TrimRight(frame, "\r\n")
	if len(trimmed) == 0 {
		return nil
	}

	s.upMu.Lock()
	defer s.upMu.Unlock()

	if _, err := s.cfg.Stdout.Write(trimmed); err != nil {
		return err
	}

	_, err := s.cfg.Stdout.Write([]byte{'\n'})

	return err
}

func (s *proxySession) writeErrorResponse(ctx context.Context, id json.RawMessage, code int, message string) {
	resp, err := BuildErrorResponse(id, code, message)
	if err != nil {
		slog.ErrorContext(ctx, "failed to build json-rpc error response",
			slog.Any("error", err),
		)

		return
	}

	if writeErr := s.writeUpstream(resp); writeErr != nil {
		slog.WarnContext(ctx, "failed to write json-rpc error response to upstream",
			slog.Any("error", writeErr),
		)
	}
}

func resolveTargetCommand(targetCommand string, targetArgs []string) (string, []string, string, error) {
	trimmedCmd := strings.TrimSpace(targetCommand)
	if trimmedCmd == "" {
		return "", nil, "", errors.New("target command is required")
	}

	if len(targetArgs) > 0 {
		args := slices.Clone(targetArgs)
		return trimmedCmd, args, formatTargetCommand(trimmedCmd, args), nil
	}

	tokens, err := splitCommandLine(trimmedCmd)
	if err != nil {
		return "", nil, "", fmt.Errorf("parse target command: %w", err)
	}

	if len(tokens) == 0 {
		return "", nil, "", errors.New("target command is required")
	}

	return tokens[0], tokens[1:], trimmedCmd, nil
}

func splitCommandLine(input string) ([]string, error) {
	var (
		tokens   []string
		current  strings.Builder
		inToken  bool
		inSingle bool
		inDouble bool
		escaped  bool
	)

	for _, r := range input {
		if escaped {
			if inDouble && r != '"' && r != '\\' && r != '$' && r != '`' {
				current.WriteByte('\\')
			}

			current.WriteRune(r)
			inToken = true
			escaped = false

			continue
		}

		if inSingle {
			if r == '\'' {
				inSingle = false
			} else {
				current.WriteRune(r)
			}

			continue
		}

		if inDouble {
			switch r {
			case '"':
				inDouble = false
			case '\\':
				escaped = true
			default:
				current.WriteRune(r)
			}

			continue
		}

		switch {
		case r == '\\':
			escaped = true
			inToken = true
		case r == '\'':
			inSingle = true
			inToken = true
		case r == '"':
			inDouble = true
			inToken = true
		case unicode.IsSpace(r):
			if inToken {
				tokens = append(tokens, current.String())
				current.Reset()
				inToken = false
			}
		default:
			current.WriteRune(r)
			inToken = true
		}
	}

	if escaped {
		return nil, errors.New("dangling escape sequence in target command")
	}

	if inSingle {
		return nil, errors.New("unterminated single quote in target command")
	}

	if inDouble {
		return nil, errors.New("unterminated double quote in target command")
	}

	if inToken {
		tokens = append(tokens, current.String())
	}

	return tokens, nil
}

func formatTargetCommand(bin string, args []string) string {
	parts := make([]string, 0, 1+len(args))
	parts = append(parts, quoteArgIfNeeded(bin))

	for _, arg := range args {
		parts = append(parts, quoteArgIfNeeded(arg))
	}

	return strings.Join(parts, " ")
}

func quoteArgIfNeeded(s string) string {
	if s == "" {
		return `""`
	}

	if strings.ContainsAny(s, " \t\n\r\"'\\") {
		return strconv.Quote(s)
	}

	return s
}

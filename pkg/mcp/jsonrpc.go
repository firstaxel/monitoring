// Package mcp implements a transparent JSON-RPC 2.0 stdio proxy for Model
// Context Protocol (MCP) servers with tool-call interception.
package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

const (
	// JSONRPCVersion is the JSON-RPC protocol version used by MCP.
	JSONRPCVersion = "2.0"

	// MethodInitialize is the MCP session initialization request method.
	MethodInitialize = "initialize"

	// MethodToolsCall is the MCP tool invocation request method.
	MethodToolsCall = "tools/call"

	// JSONRPCInvalidParamsCode is the standard JSON-RPC 2.0 invalid params error code.
	JSONRPCInvalidParamsCode = -32602

	// JSONRPCInternalErrorCode is the standard JSON-RPC 2.0 internal error code.
	JSONRPCInternalErrorCode = -32603
)

// Message represents a raw JSON-RPC 2.0 message envelope preserving payload
// fields verbatim as json.RawMessage.
type Message struct {
	JSONRPC string          `json:"jsonrpc,omitempty"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   json.RawMessage `json:"error,omitempty"`
}

// HasID reports whether the message carries a non-null JSON-RPC id.
func (m Message) HasID() bool {
	return hasJSONValue(m.ID)
}

// IsResponse reports whether the message is a JSON-RPC 2.0 response rather
// than a request or notification.
func (m Message) IsResponse() bool {
	if m.Method != "" || !m.HasID() {
		return false
	}

	return len(bytes.TrimSpace(m.Result)) > 0 || len(bytes.TrimSpace(m.Error)) > 0
}

// RPCError represents a JSON-RPC 2.0 error object.
type RPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

// InitializeParams holds client metadata extracted from an MCP initialize request.
type InitializeParams struct {
	ClientInfo struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"clientInfo"`
}

// ToolCallParams represents the parameters of an MCP tools/call request.
type ToolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

// ToolContent represents a single content item in an MCP tool call result.
type ToolContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// ToolResult represents an MCP tools/call result payload.
type ToolResult struct {
	Content []ToolContent `json:"content"`
	IsError bool          `json:"isError"`
}

type responseEnvelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// ParseMessage decodes a raw JSON-RPC 2.0 frame into a Message envelope while
// keeping its payload fields intact as json.RawMessage.
func ParseMessage(frame []byte) (Message, error) {
	var msg Message
	if err := json.Unmarshal(bytes.TrimSpace(frame), &msg); err != nil {
		return Message{}, fmt.Errorf("unmarshal json-rpc message: %w", err)
	}

	return msg, nil
}

// ParseInitializeClientName extracts params.clientInfo.name from an initialize
// request. It returns an empty string if the field is absent or unreadable.
func ParseInitializeClientName(params json.RawMessage) string {
	trimmed := bytes.TrimSpace(params)
	if len(trimmed) == 0 {
		return ""
	}

	var initParams InitializeParams
	if err := json.Unmarshal(trimmed, &initParams); err != nil {
		return ""
	}

	return strings.TrimSpace(initParams.ClientInfo.Name)
}

// ParseToolCallParams decodes tools/call parameters, defaulting empty or null
// arguments to an empty JSON object ({}).
func ParseToolCallParams(params json.RawMessage) (ToolCallParams, error) {
	trimmed := bytes.TrimSpace(params)
	if len(trimmed) == 0 {
		return ToolCallParams{}, errors.New("tools/call params are required")
	}

	var parsed ToolCallParams
	if err := json.Unmarshal(trimmed, &parsed); err != nil {
		return ToolCallParams{}, fmt.Errorf("decode tools/call params: %w", err)
	}

	parsed.Name = strings.TrimSpace(parsed.Name)
	if parsed.Name == "" {
		return ToolCallParams{}, errors.New("tools/call params.name is required")
	}

	if !hasJSONValue(parsed.Arguments) {
		parsed.Arguments = json.RawMessage(`{}`)
	} else {
		parsed.Arguments = bytes.Clone(bytes.TrimSpace(parsed.Arguments))
	}

	return parsed, nil
}

// CanonicalID normalizes a raw JSON-RPC id into a correlation key that
// distinguishes string IDs from numeric IDs and ignores insignificant JSON
// whitespace. Returns ("", false) when raw is empty or null.
func CanonicalID(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", false
	}

	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err == nil {
			return "s:" + s, true
		}
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()

	var num json.Number
	if err := dec.Decode(&num); err == nil {
		if i, err := num.Int64(); err == nil {
			return "n:" + strconv.FormatInt(i, 10), true
		}

		if f, err := num.Float64(); err == nil {
			if !math.IsNaN(f) && !math.IsInf(f, 0) && math.Trunc(f) == f && f >= math.MinInt64 && f < math.MaxInt64 {
				return "n:" + strconv.FormatInt(int64(f), 10), true
			}

			return "f:" + strconv.FormatFloat(f, 'g', -1, 64), true
		}

		return "n:" + num.String(), true
	}

	return "r:" + string(trimmed), true
}

// ParseToolCallResponse inspects a raw downstream JSON-RPC 2.0 response frame.
// It returns the raw result payload and nil on success. When the downstream
// server returned a JSON-RPC error or an MCP tool result with isError=true, it
// returns a non-nil error so the journal records the action as FAILED while
// allowing the proxy to forward the original raw frame verbatim.
func ParseToolCallResponse(frame []byte) (json.RawMessage, error) {
	msg, err := ParseMessage(frame)
	if err != nil {
		return nil, fmt.Errorf("parse downstream tool response: %w", err)
	}

	if hasJSONValue(msg.Error) {
		trimmedErr := bytes.Clone(bytes.TrimSpace(msg.Error))

		var rpcErr RPCError
		if unmarshalErr := json.Unmarshal(trimmedErr, &rpcErr); unmarshalErr == nil && rpcErr.Message != "" {
			return trimmedErr, fmt.Errorf("downstream rpc error (%d): %s", rpcErr.Code, rpcErr.Message)
		}

		return trimmedErr, fmt.Errorf("downstream rpc error: %s", string(trimmedErr))
	}

	trimmedResult := bytes.Clone(bytes.TrimSpace(msg.Result))
	if len(trimmedResult) > 0 {
		var toolRes ToolResult
		if unmarshalErr := json.Unmarshal(trimmedResult, &toolRes); unmarshalErr == nil && toolRes.IsError {
			if detail := extractToolErrorText(toolRes.Content); detail != "" {
				return trimmedResult, fmt.Errorf("downstream tool error: %s", detail)
			}

			return trimmedResult, errors.New("downstream tool returned isError=true")
		}
	}

	return trimmedResult, nil
}

// BuildBlockedResponse constructs a JSON-RPC 2.0 MCP tool result response with
// isError: true indicating that the tool call was blocked.
func BuildBlockedResponse(id json.RawMessage, toolName, reason string) ([]byte, error) {
	toolName = strings.TrimSpace(toolName)
	reason = strings.TrimSpace(reason)

	var text string
	switch {
	case toolName != "" && reason != "":
		text = fmt.Sprintf("Blocked tool call %q: %s", toolName, reason)
	case reason != "":
		text = fmt.Sprintf("Blocked tool call: %s", reason)
	case toolName != "":
		text = fmt.Sprintf("Blocked tool call %q by policy", toolName)
	default:
		text = "Blocked tool call by policy"
	}

	return marshalToolResultResponse(id, text, true)
}

// BuildDryRunResponse constructs a JSON-RPC 2.0 MCP synthetic tool result
// response with isError: false indicating that the tool call ran in dry-run mode.
func BuildDryRunResponse(id json.RawMessage, toolName, reason string) ([]byte, error) {
	toolName = strings.TrimSpace(toolName)
	reason = strings.TrimSpace(reason)

	var text string
	switch {
	case toolName != "" && reason != "":
		text = fmt.Sprintf("[DRY RUN] %s: %s", toolName, reason)
	case toolName != "":
		text = fmt.Sprintf("[DRY RUN] tool call %q was not forwarded", toolName)
	case reason != "":
		text = fmt.Sprintf("[DRY RUN] %s", reason)
	default:
		text = "[DRY RUN] tool call was not forwarded"
	}

	return marshalToolResultResponse(id, text, false)
}

// BuildErrorResponse constructs a JSON-RPC 2.0 error response preserving the
// original request id (or null if absent).
func BuildErrorResponse(id json.RawMessage, code int, message string) ([]byte, error) {
	if strings.TrimSpace(message) == "" {
		message = "internal error"
	}

	data, err := json.Marshal(responseEnvelope{
		JSONRPC: JSONRPCVersion,
		ID:      normalizeResponseID(id),
		Error: &RPCError{
			Code:    code,
			Message: message,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("marshal json-rpc error response: %w", err)
	}

	return data, nil
}

func marshalToolResultResponse(id json.RawMessage, text string, isError bool) ([]byte, error) {
	data, err := json.Marshal(responseEnvelope{
		JSONRPC: JSONRPCVersion,
		ID:      normalizeResponseID(id),
		Result: ToolResult{
			Content: []ToolContent{
				{
					Type: "text",
					Text: text,
				},
			},
			IsError: isError,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("marshal mcp tool result response: %w", err)
	}

	return data, nil
}

func normalizeResponseID(id json.RawMessage) json.RawMessage {
	trimmed := bytes.TrimSpace(id)
	if len(trimmed) == 0 {
		return json.RawMessage("null")
	}

	return trimmed
}

func hasJSONValue(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null"))
}

func extractToolErrorText(content []ToolContent) string {
	parts := make([]string, 0, len(content))
	for _, item := range content {
		if text := strings.TrimSpace(item.Text); text != "" {
			parts = append(parts, text)
		}
	}

	return strings.Join(parts, "; ")
}

package adapter

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
)

const genericAdapterName = "generic"

// Generic is a fallback connector adapter that matches any tool call when
// registered last. It records raw tool output without capturing pre-state or
// supporting rollback.
type Generic struct{}

var (
	_ ConnectorAdapter = (*Generic)(nil)
	_ Describer        = (*Generic)(nil)
	_ Toggleable       = (*Generic)(nil)
)

// NewGeneric returns a new Generic fallback adapter.
func NewGeneric() *Generic {
	return &Generic{}
}

// Name returns the adapter identifier.
func (*Generic) Name() string {
	return genericAdapterName
}

// Description returns a human-readable summary of the adapter.
func (*Generic) Description() string {
	return "Fallback adapter that records tool output without state snapshotting or rollback"
}

// Enabled reports that the fallback adapter is always enabled.
func (*Generic) Enabled() bool {
	return true
}

// CanHandle always returns true so Generic acts as a catch-all when registered last.
func (*Generic) CanHandle(string, json.RawMessage) bool {
	return true
}

// CaptureBeforeState returns nil because the generic adapter does not snapshot pre-state.
func (*Generic) CaptureBeforeState(context.Context, string, json.RawMessage) (json.RawMessage, error) {
	return nil, nil
}

// CaptureAfterState returns a copy of the raw tool result.
func (*Generic) CaptureAfterState(_ context.Context, _ string, _ json.RawMessage, toolResult json.RawMessage) (json.RawMessage, error) {
	if len(toolResult) == 0 {
		return nil, nil
	}
	return slices.Clone(toolResult), nil
}

// BuildInversePlan returns nil because the generic adapter cannot construct an inverse plan.
func (*Generic) BuildInversePlan(string, json.RawMessage, json.RawMessage, json.RawMessage) (json.RawMessage, error) {
	return nil, nil
}

// ExecuteRollback always returns an explicit error wrapping ErrRollbackUnsupported.
func (*Generic) ExecuteRollback(context.Context, json.RawMessage) error {
	return fmt.Errorf("generic adapter: %w", ErrRollbackUnsupported)
}

// Package adapter defines the pluggable connector adapter interface, registry,
// and built-in adapters for capturing pre/post state and executing rollbacks.
package adapter

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/firstaxel/monitoring/pkg/policy"
)

// ErrRollbackUnsupported is returned by adapters that do not support rolling
// back tool calls.
var ErrRollbackUnsupported = errors.New("adapter: rollback not supported")

// ConnectorAdapter captures state around a tool invocation and executes
// deterministic rollbacks using an inverse plan.
type ConnectorAdapter interface {
	Name() string
	CanHandle(toolName string, args json.RawMessage) bool
	CaptureBeforeState(ctx context.Context, toolName string, args json.RawMessage) (json.RawMessage, error)
	CaptureAfterState(ctx context.Context, toolName string, args json.RawMessage, toolResult json.RawMessage) (json.RawMessage, error)
	BuildInversePlan(toolName string, args json.RawMessage, beforeState json.RawMessage, afterState json.RawMessage) (json.RawMessage, error)
	ExecuteRollback(ctx context.Context, inversePlan json.RawMessage) error
}

// Describer is an optional interface that adapters may implement to expose a
// human-readable description in Registry.List.
type Describer interface {
	Description() string
}

// Toggleable is an optional interface that adapters may implement to report
// whether they are enabled in Registry.List. Adapters that do not implement
// Toggleable are reported as enabled.
type Toggleable interface {
	Enabled() bool
}

// SecretResolver resolves per-organization connector credentials by name for
// multi-tenant server-side adapters without reading process environment
// variables.
type SecretResolver interface {
	Resolve(ctx context.Context, orgID, name string) (string, error)
}

type orgIDContextKey struct{}

// WithOrgID returns a child context carrying orgID for multi-tenant adapter
// operations such as REST SecretResolver lookups.
func WithOrgID(ctx context.Context, orgID string) context.Context {
	return context.WithValue(ctx, orgIDContextKey{}, orgID)
}

// OrgIDFromContext returns the organization ID stored in ctx by WithOrgID, or
// an empty string when unset.
func OrgIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}

	orgID, _ := ctx.Value(orgIDContextKey{}).(string)

	return orgID
}

// Info describes a registered connector adapter for status and dashboard views.
type Info struct {
	Name        string `json:"name"`
	Enabled     bool   `json:"enabled"`
	Description string `json:"description"`
}

// Registry holds an ordered set of connector adapters and resolves the first
// matching adapter for a tool call.
type Registry struct {
	adapters []ConnectorAdapter
	byName   map[string]ConnectorAdapter
}

// NewRegistry constructs a Registry from adapters in precedence order. Nil
// adapters are ignored.
func NewRegistry(adapters ...ConnectorAdapter) *Registry {
	r := &Registry{
		adapters: make([]ConnectorAdapter, 0, len(adapters)),
		byName:   make(map[string]ConnectorAdapter, len(adapters)),
	}

	for _, a := range adapters {
		if a == nil {
			continue
		}
		r.adapters = append(r.adapters, a)
		name := a.Name()
		if _, exists := r.byName[name]; !exists {
			r.byName[name] = a
		}
	}

	return r
}

// Match returns the first registered adapter whose CanHandle returns true for
// toolName and args, or nil if no adapter matches.
func (r *Registry) Match(toolName string, args json.RawMessage) ConnectorAdapter {
	if r == nil {
		return nil
	}
	for _, a := range r.adapters {
		if a.CanHandle(toolName, args) {
			return a
		}
	}
	return nil
}

// ByName returns the registered adapter with the exact name, if present.
func (r *Registry) ByName(name string) (ConnectorAdapter, bool) {
	if r == nil {
		return nil, false
	}
	a, ok := r.byName[name]
	return a, ok
}

// ForPolicy builds a fresh Registry configured from cfg while reusing stateful
// resources (such as the target PostgreSQL pool and REST HTTP client) and any
// custom adapters registered on r. Precedence order is:
//  1. REST (exact tool_name routes ahead of built-in filesystem tool names)
//  2. Filesystem
//  3. Target PostgreSQL (when registered on r)
//  4. Any other custom registered adapters
//  5. Generic fallback
func (r *Registry) ForPolicy(cfg policy.Config) *Registry {
	var (
		existingREST *REST
		existingPG   *Postgres
		custom       []ConnectorAdapter
	)

	if r != nil {
		for _, a := range r.adapters {
			switch typed := a.(type) {
			case *REST:
				if existingREST == nil {
					existingREST = typed
				}
			case *Postgres:
				if existingPG == nil {
					existingPG = typed
				}
			case *Filesystem, *Generic:
				// Rebuilt below from cfg.
			default:
				switch a.Name() {
				case restAdapterName, filesystemAdapterName, postgresAdapterName, genericAdapterName:
					// Skip stale built-in adapter names.
				default:
					custom = append(custom, a)
				}
			}
		}
	}

	adapters := make([]ConnectorAdapter, 0, 4+len(custom))
	adapters = append(adapters, existingREST.WithRoutes(cfg.RESTAdapters))
	adapters = append(adapters, NewFilesystem(cfg.Filesystem))
	if existingPG != nil {
		adapters = append(adapters, existingPG.WithConfig(cfg.Postgres))
	}
	adapters = append(adapters, custom...)
	adapters = append(adapters, NewGeneric())

	return NewRegistry(adapters...)
}

// List returns metadata for all registered adapters in registration order.
func (r *Registry) List() []Info {
	if r == nil {
		return nil
	}

	out := make([]Info, 0, len(r.adapters))
	for _, a := range r.adapters {
		info := Info{
			Name:    a.Name(),
			Enabled: true,
		}
		if t, ok := a.(Toggleable); ok {
			info.Enabled = t.Enabled()
		}
		if d, ok := a.(Describer); ok {
			info.Description = d.Description()
		}
		out = append(out, info)
	}
	return out
}

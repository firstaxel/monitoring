// Package policy implements a fail-closed tool-call classification engine
// driven by JSON configuration, SQL verb inspection, and built-in defaults.
package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"
)

// Classification represents the risk and reversibility tier of a tool call.
type Classification string

const (
	// ReadOnly indicates a tool call does not mutate target state.
	ReadOnly Classification = "READ_ONLY"

	// Reversible indicates a tool call mutates state in a way that can be snapshotted and undone.
	Reversible Classification = "REVERSIBLE"

	// Irreversible indicates a tool call cannot be safely undone and is blocked by default.
	Irreversible Classification = "IRREVERSIBLE"
)

// Valid reports whether c is a recognized classification value.
func (c Classification) Valid() bool {
	switch c {
	case ReadOnly, Reversible, Irreversible:
		return true
	default:
		return false
	}
}

// Config defines the policy rules and adapter configuration loaded from JSON
// or stored in the policy database.
type Config struct {
	DefaultClassification Classification      `json:"default_classification"`
	Rules                 []Rule              `json:"rules,omitempty"`
	Filesystem            FilesystemConfig    `json:"filesystem"`
	Postgres              PostgresConfig      `json:"postgres"`
	RESTAdapters          []RESTAdapterConfig `json:"rest_adapters,omitempty"`
}

// Rule maps a tool name glob pattern to a classification and explanation.
type Rule struct {
	Pattern        string         `json:"pattern"`
	Classification Classification `json:"classification"`
	Reason         string         `json:"reason,omitempty"`
}

// FilesystemConfig configures the filesystem snapshot and rollback adapter.
type FilesystemConfig struct {
	Enabled          bool     `json:"enabled"`
	AllowedRoots     []string `json:"allowed_roots,omitempty"`
	MaxSnapshotBytes int64    `json:"max_snapshot_bytes,omitempty"`
	ToolPatterns     []string `json:"tool_patterns,omitempty"`
}

// PostgresConfig configures the PostgreSQL target adapter.
type PostgresConfig struct {
	ToolPatterns []string `json:"tool_patterns,omitempty"`
}

// RESTAdapterConfig configures a single HTTP/REST tool mapping for pre-state
// snapshotting and rollback.
type RESTAdapterConfig struct {
	ToolName       string `json:"tool_name"`
	BaseURL        string `json:"base_url"`
	AuthHeader     string `json:"auth_header,omitempty"`
	AuthEnv        string `json:"auth_env,omitempty"`
	Method         string `json:"method"`
	PathTemplate   string `json:"path_template"`
	IDField        string `json:"id_field,omitempty"`
	ResponseIDPath string `json:"response_id_path,omitempty"`
}

// Decision describes the outcome of classifying a tool call.
type Decision struct {
	Classification Classification
	Reason         string
	MatchedRule    string
}

// Engine evaluates tool calls against a validated policy configuration.
type Engine struct {
	cfg Config
}

// NewDefault returns an Engine configured with the fail-closed default
// classification (Irreversible) and no custom rules.
func NewDefault() *Engine {
	return &Engine{
		cfg: Config{
			DefaultClassification: Irreversible,
		},
	}
}

// New validates cfg and returns an Engine. An empty DefaultClassification
// defaults to Irreversible (fail-closed).
func New(cfg Config) (*Engine, error) {
	if cfg.DefaultClassification == "" {
		cfg.DefaultClassification = Irreversible
	}
	if !cfg.DefaultClassification.Valid() {
		return nil, fmt.Errorf("policy: invalid default_classification %q", cfg.DefaultClassification)
	}

	for i, rule := range cfg.Rules {
		if err := validateRule(rule); err != nil {
			return nil, fmt.Errorf("policy: rules[%d]: %w", i, err)
		}
	}

	if cfg.Filesystem.MaxSnapshotBytes < 0 {
		return nil, fmt.Errorf("policy: filesystem.max_snapshot_bytes must be non-negative")
	}
	for i, pattern := range cfg.Filesystem.ToolPatterns {
		if err := validatePattern(pattern); err != nil {
			return nil, fmt.Errorf("policy: filesystem.tool_patterns[%d]: %w", i, err)
		}
	}

	for i, pattern := range cfg.Postgres.ToolPatterns {
		if err := validatePattern(pattern); err != nil {
			return nil, fmt.Errorf("policy: postgres.tool_patterns[%d]: %w", i, err)
		}
	}

	for i, adapter := range cfg.RESTAdapters {
		if err := validateRESTAdapter(adapter); err != nil {
			return nil, fmt.Errorf("policy: rest_adapters[%d]: %w", i, err)
		}
	}

	return &Engine{cfg: cloneConfig(cfg)}, nil
}

// Parse strictly decodes JSON policy configuration (rejecting unknown fields
// and trailing data) and returns a validated Engine.
func Parse(data []byte) (*Engine, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()

	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("policy: decode config: %w", err)
	}

	var trailing struct{}
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err != nil {
			return nil, fmt.Errorf("policy: decode trailing data: %w", err)
		}
		return nil, errors.New("policy: config must contain a single JSON object")
	}

	return New(cfg)
}

// Load reads a JSON policy file from filePath, rejects unknown fields,
// validates the configuration, and returns an Engine.
func Load(filePath string) (*Engine, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("policy: read %q: %w", filePath, err)
	}

	engine, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("policy: load %q: %w", filePath, err)
	}

	return engine, nil
}

// Config returns a deep copy of the engine's validated configuration.
func (e *Engine) Config() Config {
	return cloneConfig(e.cfg)
}

func validateRule(rule Rule) error {
	if err := validatePattern(rule.Pattern); err != nil {
		return err
	}
	if !rule.Classification.Valid() {
		return fmt.Errorf("invalid classification %q", rule.Classification)
	}
	return nil
}

func validatePattern(pattern string) error {
	if strings.TrimSpace(pattern) == "" {
		return errors.New("pattern must not be empty")
	}
	if _, err := path.Match(pattern, ""); err != nil {
		return fmt.Errorf("invalid glob pattern %q: %w", pattern, err)
	}
	return nil
}

func validateRESTAdapter(adapter RESTAdapterConfig) error {
	if strings.TrimSpace(adapter.ToolName) == "" {
		return errors.New("tool_name must not be empty")
	}

	if strings.TrimSpace(adapter.BaseURL) == "" {
		return errors.New("base_url must not be empty")
	}
	parsed, err := url.Parse(adapter.BaseURL)
	if err != nil {
		return fmt.Errorf("invalid base_url %q: %w", adapter.BaseURL, err)
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return fmt.Errorf("base_url %q must include http/https scheme and host", adapter.BaseURL)
	}

	method := strings.ToUpper(strings.TrimSpace(adapter.Method))
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
	default:
		return fmt.Errorf("invalid HTTP method %q", adapter.Method)
	}

	if err := validatePathTemplate(adapter.PathTemplate); err != nil {
		return err
	}

	return nil
}

func validatePathTemplate(tmpl string) error {
	if strings.TrimSpace(tmpl) == "" {
		return errors.New("path_template must not be empty")
	}
	if !strings.HasPrefix(tmpl, "/") {
		return fmt.Errorf("path_template %q must start with '/'", tmpl)
	}

	inPlaceholder := false
	placeholderStart := 0
	for i := range len(tmpl) {
		switch tmpl[i] {
		case '{':
			if inPlaceholder {
				return fmt.Errorf("path_template %q contains nested '{'", tmpl)
			}
			inPlaceholder = true
			placeholderStart = i + 1
		case '}':
			if !inPlaceholder {
				return fmt.Errorf("path_template %q contains unmatched '}'", tmpl)
			}
			placeholder := tmpl[placeholderStart:i]
			if strings.TrimSpace(placeholder) == "" {
				return fmt.Errorf("path_template %q contains empty placeholder '{%s}'", tmpl, placeholder)
			}
			inPlaceholder = false
		}
	}
	if inPlaceholder {
		return fmt.Errorf("path_template %q contains unclosed '{'", tmpl)
	}

	return nil
}

func cloneConfig(cfg Config) Config {
	out := cfg
	out.Rules = slices.Clone(cfg.Rules)
	out.Filesystem.AllowedRoots = slices.Clone(cfg.Filesystem.AllowedRoots)
	out.Filesystem.ToolPatterns = slices.Clone(cfg.Filesystem.ToolPatterns)
	out.Postgres.ToolPatterns = slices.Clone(cfg.Postgres.ToolPatterns)
	out.RESTAdapters = slices.Clone(cfg.RESTAdapters)
	return out
}

package service

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	null "github.com/aarondl/null/v9"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/firstaxel/monitoring/pkg/adapter"
	"github.com/firstaxel/monitoring/pkg/db"
	policysqlc "github.com/firstaxel/monitoring/pkg/db/policy/sqlc"
	"github.com/firstaxel/monitoring/pkg/policy"
)

// PolicyRepository defines the policy_db data access methods required by
// PolicyService. *policydb.DB satisfies this interface.
type PolicyRepository interface {
	GetPolicy(ctx context.Context, tenantID pgtype.UUID) (policysqlc.Policy, error)
	ListPolicyVersions(ctx context.Context, tenantID pgtype.UUID) ([]policysqlc.PolicyVersion, error)
	InTx(ctx context.Context, fn func(policysqlc.Querier) error) error
}

// Policy represents the active policy configuration for a tenant.
type Policy struct {
	TenantID   string
	ConfigJSON json.RawMessage
	Version    int32
	UpdatedAt  time.Time
	IsDefault  bool
}

// PolicyVersion represents a historical policy snapshot for auditing and revert.
type PolicyVersion struct {
	ID         string
	TenantID   string
	Version    int32
	ConfigJSON json.RawMessage
	ChangeNote *string
	CreatedAt  time.Time
}

// UpdatePolicyRequest contains the inputs for updating a tenant's policy.
type UpdatePolicyRequest struct {
	TenantID   string
	ConfigJSON json.RawMessage
	ChangeNote *string
}

// TestPolicyRequest contains the inputs for evaluating a tool call against a
// tenant's active policy or an optional draft policy config.
type TestPolicyRequest struct {
	TenantID      string
	ToolName      string
	ArgumentsJSON json.RawMessage
	ConfigJSON    json.RawMessage
}

// TestPolicyResult describes the classification and adapter match for a tested
// tool call.
type TestPolicyResult struct {
	Classification string
	Reason         string
	MatchedRule    string
	MatchedAdapter string
}

// PolicyService manages tenant tool-classification policies and version history
// backed exclusively by policy_db.
type PolicyService struct {
	repo     PolicyRepository
	fallback *policy.Engine
	adapters *adapter.Registry
}

var _ PolicyProvider = (*PolicyService)(nil)

// NewPolicyService creates a PolicyService backed by repo, falling back to
// fallback (or policy.NewDefault() when nil) when a tenant has no stored policy.
func NewPolicyService(repo PolicyRepository, fallback *policy.Engine, adapters *adapter.Registry) *PolicyService {
	if fallback == nil {
		fallback = policy.NewDefault()
	}

	return &PolicyService{
		repo:     repo,
		fallback: fallback,
		adapters: adapters,
	}
}

// GetPolicy returns the active policy for tenantID, falling back to the
// startup/default policy with Version 0 when no tenant-specific policy exists.
func (s *PolicyService) GetPolicy(ctx context.Context, tenantID string) (Policy, error) {
	tid, err := parseUUID("tenant_id", tenantID)
	if err != nil {
		return Policy{}, err
	}

	row, err := s.repo.GetPolicy(ctx, tid)
	if err != nil {
		if db.IsNotFound(err) {
			raw, marshalErr := json.Marshal(s.fallback.Config())
			if marshalErr != nil {
				return Policy{}, fmt.Errorf("marshal fallback policy config: %w", marshalErr)
			}

			return Policy{
				TenantID:   formatUUID(tid),
				ConfigJSON: raw,
				Version:    0,
				IsDefault:  true,
			}, nil
		}

		return Policy{}, fmt.Errorf("get policy: %w", err)
	}

	return Policy{
		TenantID:   formatUUID(row.TenantID),
		ConfigJSON: cloneRawJSON(row.ConfigJson),
		Version:    row.Version,
		UpdatedAt:  timestampToTime(row.UpdatedAt),
		IsDefault:  false,
	}, nil
}

// UpdatePolicy validates req.ConfigJSON, upserts the tenant policy, and records
// an immutable policy_versions snapshot atomically inside a transaction.
func (s *PolicyService) UpdatePolicy(ctx context.Context, req UpdatePolicyRequest) (Policy, error) {
	tid, err := parseUUID("tenant_id", req.TenantID)
	if err != nil {
		return Policy{}, err
	}

	if len(bytes.TrimSpace(req.ConfigJSON)) == 0 {
		return Policy{}, validationError("config_json is required")
	}

	engine, err := policy.Parse(req.ConfigJSON)
	if err != nil {
		return Policy{}, validationError(fmt.Sprintf("invalid policy config: %v", err))
	}

	canonical, err := json.Marshal(engine.Config())
	if err != nil {
		return Policy{}, fmt.Errorf("marshal validated policy config: %w", err)
	}

	versionID, err := newUUID()
	if err != nil {
		return Policy{}, err
	}

	var updated policysqlc.Policy

	err = s.repo.InTx(ctx, func(q policysqlc.Querier) error {
		var txErr error

		updated, txErr = q.UpsertPolicy(ctx, policysqlc.UpsertPolicyParams{
			TenantID:   tid,
			ConfigJson: canonical,
		})
		if txErr != nil {
			return fmt.Errorf("upsert policy: %w", txErr)
		}

		_, txErr = q.InsertPolicyVersion(ctx, policysqlc.InsertPolicyVersionParams{
			ID:         versionID,
			TenantID:   tid,
			Version:    updated.Version,
			ConfigJson: canonical,
			ChangeNote: null.StringFromPtr(req.ChangeNote),
		})
		if txErr != nil {
			return fmt.Errorf("insert policy version: %w", txErr)
		}

		return nil
	})
	if err != nil {
		return Policy{}, err
	}

	slog.InfoContext(ctx, "policy updated",
		slog.String("tenant_id", formatUUID(tid)),
		slog.Int("version", int(updated.Version)),
	)

	return Policy{
		TenantID:   formatUUID(updated.TenantID),
		ConfigJSON: cloneRawJSON(updated.ConfigJson),
		Version:    updated.Version,
		UpdatedAt:  timestampToTime(updated.UpdatedAt),
		IsDefault:  false,
	}, nil
}

// ListPolicyVersions returns historical policy versions for tenantID ordered by
// version descending, optionally truncated to limit when limit > 0.
func (s *PolicyService) ListPolicyVersions(ctx context.Context, tenantID string, limit int32) ([]PolicyVersion, error) {
	tid, err := parseUUID("tenant_id", tenantID)
	if err != nil {
		return nil, err
	}

	if limit < 0 {
		return nil, validationError("limit must not be negative")
	}

	rows, err := s.repo.ListPolicyVersions(ctx, tid)
	if err != nil {
		return nil, fmt.Errorf("list policy versions: %w", err)
	}

	if limit > 0 && len(rows) > int(limit) {
		rows = rows[:limit]
	}

	versions := make([]PolicyVersion, 0, len(rows))
	for _, row := range rows {
		versions = append(versions, PolicyVersion{
			ID:         formatUUID(row.ID),
			TenantID:   formatUUID(row.TenantID),
			Version:    row.Version,
			ConfigJSON: cloneRawJSON(row.ConfigJson),
			ChangeNote: row.ChangeNote.Ptr(),
			CreatedAt:  timestampToTime(row.CreatedAt),
		})
	}

	return versions, nil
}

// TestPolicy classifies a hypothetical tool call against req.ConfigJSON when
// provided, or against the tenant's active policy otherwise, and reports the
// matching connector adapter.
func (s *PolicyService) TestPolicy(ctx context.Context, req TestPolicyRequest) (TestPolicyResult, error) {
	toolName := strings.TrimSpace(req.ToolName)
	if toolName == "" {
		return TestPolicyResult{}, validationError("tool_name is required")
	}

	args, err := normalizeJSONArgs(req.ArgumentsJSON)
	if err != nil {
		return TestPolicyResult{}, err
	}

	var engine *policy.Engine

	if len(bytes.TrimSpace(req.ConfigJSON)) > 0 {
		engine, err = policy.Parse(req.ConfigJSON)
		if err != nil {
			return TestPolicyResult{}, validationError(fmt.Sprintf("invalid policy config: %v", err))
		}
	} else {
		engine, err = s.ActiveEngine(ctx, req.TenantID)
		if err != nil {
			return TestPolicyResult{}, err
		}
	}

	decision := engine.Classify(toolName, args)

	reg := s.adapters.ForPolicy(engine.Config())

	matchedAdapter := adapter.NewGeneric().Name()
	if a := reg.Match(toolName, args); a != nil {
		matchedAdapter = a.Name()
	}

	return TestPolicyResult{
		Classification: string(decision.Classification),
		Reason:         decision.Reason,
		MatchedRule:    decision.MatchedRule,
		MatchedAdapter: matchedAdapter,
	}, nil
}

// ActiveEngine loads and parses the active policy engine for tenantID, falling
// back to the startup/default engine when no tenant policy has been saved.
func (s *PolicyService) ActiveEngine(ctx context.Context, tenantID string) (*policy.Engine, error) {
	tid, err := parseUUID("tenant_id", tenantID)
	if err != nil {
		return nil, err
	}

	row, err := s.repo.GetPolicy(ctx, tid)
	if err != nil {
		if db.IsNotFound(err) {
			return s.fallback, nil
		}

		return nil, fmt.Errorf("load active policy: %w", err)
	}

	engine, err := policy.Parse(row.ConfigJson)
	if err != nil {
		return nil, fmt.Errorf("parse stored policy config for tenant %s: %w", formatUUID(tid), err)
	}

	return engine, nil
}

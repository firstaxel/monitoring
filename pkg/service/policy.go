package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	null "github.com/aarondl/null/v9"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/firstaxel/monitoring/pkg/adapter"
	"github.com/firstaxel/monitoring/pkg/apperr"
	"github.com/firstaxel/monitoring/pkg/db"
	policysqlc "github.com/firstaxel/monitoring/pkg/db/policy/sqlc"
	"github.com/firstaxel/monitoring/pkg/events"
	"github.com/firstaxel/monitoring/pkg/policy"
	"github.com/firstaxel/monitoring/pkg/secretbox"
)

// PolicyRepository defines the policy_db data access methods required by
// PolicyService. *policydb.DB satisfies this interface.
type PolicyRepository interface {
	GetPolicy(ctx context.Context, tenantID pgtype.UUID) (policysqlc.Policy, error)
	ListPolicyVersions(ctx context.Context, tenantID pgtype.UUID) ([]policysqlc.PolicyVersion, error)
	UpsertConnectorSecret(ctx context.Context, arg policysqlc.UpsertConnectorSecretParams) (policysqlc.ConnectorSecret, error)
	GetConnectorSecret(ctx context.Context, arg policysqlc.GetConnectorSecretParams) (policysqlc.ConnectorSecret, error)
	ListConnectorSecretNames(ctx context.Context, orgID pgtype.UUID) ([]string, error)
	DeleteConnectorSecret(ctx context.Context, arg policysqlc.DeleteConnectorSecretParams) (int64, error)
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

// PolicyOption configures optional dependencies on PolicyService.
type PolicyOption func(*PolicyService)

// WithEncryptionKey installs the 32-byte AES-256-GCM key used to encrypt and
// decrypt per-organization connector_secrets rows.
func WithEncryptionKey(key []byte) PolicyOption {
	return func(s *PolicyService) {
		s.keyMu.Lock()
		s.encryptionKey = slices.Clone(key)
		s.keyMu.Unlock()
	}
}

// WithPolicyEventBus installs an optional event bus used to publish
// PolicyUpdatedEvent messages on UpdatePolicy. Publish errors are logged and
// never fail policy updates.
func WithPolicyEventBus(bus events.Bus) PolicyOption {
	return func(s *PolicyService) {
		s.busMu.Lock()
		s.bus = bus
		s.busMu.Unlock()
	}
}

// PolicyService manages tenant tool-classification policies, version history,
// and encrypted per-organization connector secrets backed exclusively by policy_db.
type PolicyService struct {
	repo     PolicyRepository
	fallback *policy.Engine
	adapters *adapter.Registry

	busMu sync.RWMutex
	bus   events.Bus

	keyMu         sync.RWMutex
	encryptionKey []byte
}

var _ PolicyProvider = (*PolicyService)(nil)

// NewPolicyService creates a PolicyService backed by repo, falling back to
// fallback (or policy.NewDefault() when nil) when a tenant has no stored policy.
func NewPolicyService(repo PolicyRepository, fallback *policy.Engine, adapters *adapter.Registry, opts ...PolicyOption) *PolicyService {
	if fallback == nil {
		fallback = policy.NewDefault()
	}

	svc := &PolicyService{
		repo:     repo,
		fallback: fallback,
		adapters: adapters,
	}

	for _, opt := range opts {
		if opt != nil {
			opt(svc)
		}
	}

	return svc
}

// SetEncryptionKey validates and updates the AES-256-GCM key used for
// connector_secrets encryption and decryption.
func (s *PolicyService) SetEncryptionKey(key []byte) error {
	if len(key) != secretbox.KeySize {
		return fmt.Errorf("policy: encryption key must be %d bytes, got %d", secretbox.KeySize, len(key))
	}

	s.keyMu.Lock()
	s.encryptionKey = slices.Clone(key)
	s.keyMu.Unlock()

	return nil
}

// SetConnectorSecret encrypts and stores a named connector secret for orgID.
// Secret plaintext values are never logged.
func (s *PolicyService) SetConnectorSecret(ctx context.Context, orgID, name, plaintext string) error {
	oid, err := parseUUID("org_id", orgID)
	if err != nil {
		return err
	}

	secretName := strings.TrimSpace(name)
	if secretName == "" {
		return validationError("secret name is required")
	}

	if plaintext == "" {
		return validationError("secret value is required")
	}

	key, err := s.requireEncryptionKey()
	if err != nil {
		return err
	}

	ciphertext, err := secretbox.Encrypt(key, []byte(plaintext))
	if err != nil {
		return fmt.Errorf("encrypt connector secret: %w", err)
	}

	if _, err := s.repo.UpsertConnectorSecret(ctx, policysqlc.UpsertConnectorSecretParams{
		OrgID:      oid,
		Name:       secretName,
		Ciphertext: ciphertext,
	}); err != nil {
		return fmt.Errorf("upsert connector secret: %w", err)
	}

	slog.InfoContext(ctx, "connector secret stored",
		slog.String("org_id", formatUUID(oid)),
		slog.String("secret_name", secretName),
	)

	return nil
}

// ListConnectorSecretNames returns the sorted names of stored connector secrets
// for orgID without decrypting or returning secret values.
func (s *PolicyService) ListConnectorSecretNames(ctx context.Context, orgID string) ([]string, error) {
	oid, err := parseUUID("org_id", orgID)
	if err != nil {
		return nil, err
	}

	names, err := s.repo.ListConnectorSecretNames(ctx, oid)
	if err != nil {
		return nil, fmt.Errorf("list connector secret names: %w", err)
	}

	return names, nil
}

// DeleteConnectorSecret removes a named connector secret for orgID.
func (s *PolicyService) DeleteConnectorSecret(ctx context.Context, orgID, name string) error {
	oid, err := parseUUID("org_id", orgID)
	if err != nil {
		return err
	}

	secretName := strings.TrimSpace(name)
	if secretName == "" {
		return validationError("secret name is required")
	}

	affected, err := s.repo.DeleteConnectorSecret(ctx, policysqlc.DeleteConnectorSecretParams{
		OrgID: oid,
		Name:  secretName,
	})
	if err != nil {
		return fmt.Errorf("delete connector secret: %w", err)
	}
	if affected == 0 {
		return notFoundError("connector secret not found")
	}

	slog.InfoContext(ctx, "connector secret deleted",
		slog.String("org_id", formatUUID(oid)),
		slog.String("secret_name", secretName),
	)

	return nil
}

// ResolveConnectorSecret loads and decrypts a named connector secret for orgID.
// Decrypted values are never logged.
func (s *PolicyService) ResolveConnectorSecret(ctx context.Context, orgID, name string) (string, error) {
	oid, err := parseUUID("org_id", orgID)
	if err != nil {
		return "", err
	}

	secretName := strings.TrimSpace(name)
	if secretName == "" {
		return "", validationError("secret name is required")
	}

	key, err := s.requireEncryptionKey()
	if err != nil {
		return "", err
	}

	row, err := s.repo.GetConnectorSecret(ctx, policysqlc.GetConnectorSecretParams{
		OrgID: oid,
		Name:  secretName,
	})
	if err != nil {
		if db.IsNotFound(err) {
			return "", notFoundError("connector secret not found")
		}

		return "", fmt.Errorf("get connector secret: %w", err)
	}

	plaintext, err := secretbox.Decrypt(key, row.Ciphertext)
	if err != nil {
		return "", fmt.Errorf("decrypt connector secret: %w", err)
	}

	return string(plaintext), nil
}

// ConnectorSecretResolver returns an adapter.SecretResolver backed by s.
func (s *PolicyService) ConnectorSecretResolver() adapter.SecretResolver {
	return policySecretResolver{svc: s}
}

type policySecretResolver struct {
	svc *PolicyService
}

func (r policySecretResolver) Resolve(ctx context.Context, orgID, name string) (string, error) {
	if r.svc == nil {
		return "", errors.New("policy: secret resolver service is nil")
	}

	return r.svc.ResolveConnectorSecret(ctx, orgID, name)
}

func (s *PolicyService) requireEncryptionKey() ([]byte, error) {
	s.keyMu.RLock()
	key := s.encryptionKey
	s.keyMu.RUnlock()

	if len(key) == 0 {
		return nil, apperr.New(http.StatusServiceUnavailable, "encryption key is not configured", apperr.ErrValidation)
	}

	if len(key) != secretbox.KeySize {
		return nil, fmt.Errorf("policy: encryption key must be %d bytes, got %d", secretbox.KeySize, len(key))
	}

	return key, nil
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

	tenantIDStr := formatUUID(tid)
	versionIDStr := formatUUID(versionID)

	publishBestEffort(ctx, s.eventBus(), tenantIDStr, events.SubjectPolicyUpdated, func(env events.Envelope) any {
		return events.PolicyUpdatedEvent{
			Envelope: env,
			PolicyID: versionIDStr,
			Version:  int64(updated.Version),
		}
	})

	slog.InfoContext(ctx, "policy updated",
		slog.String("tenant_id", tenantIDStr),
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

func (s *PolicyService) eventBus() events.Bus {
	s.busMu.RLock()
	defer s.busMu.RUnlock()

	return s.bus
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

// Package service implements business logic and defines the repository
// interfaces it depends on.
package service

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/firstaxel/monitoring/pkg/apperr"
)

// Run status constants persisted in journal_db.runs.
const (
	RunStatusActive          = "ACTIVE"
	RunStatusCompleted       = "COMPLETED"
	RunStatusRolledBack      = "ROLLED_BACK"
	RunStatusPartialRollback = "PARTIAL_ROLLBACK"
)

// Action status constants persisted in journal_db.actions.
const (
	ActionStatusExecuted       = "EXECUTED"
	ActionStatusBlocked        = "BLOCKED"
	ActionStatusDryRun         = "DRY_RUN"
	ActionStatusRolledBack     = "ROLLED_BACK"
	ActionStatusRollbackFailed = "ROLLBACK_FAILED"
	ActionStatusFailed         = "FAILED"
)

// Rollback step status constants returned in RollbackStepResult.
const (
	RollbackStepRolledBack       = "ROLLED_BACK"
	RollbackStepSkippedNoInverse = "SKIPPED_NO_INVERSE"
	RollbackStepFailed           = "ROLLBACK_FAILED"
)

const persistCleanupTimeout = 5 * time.Second

// Repository defines the data access methods required by the legacy example Service.
type Repository interface {
	Example(ctx context.Context) (int32, error)
}

// Service provides legacy example business logic backed by a repository.
type Service struct {
	repo Repository
}

// New creates a Service with the given repository.
func New(repo Repository) *Service {
	return &Service{
		repo: repo,
	}
}

// Example runs the example query via the repository.
func (s *Service) Example(ctx context.Context) (int32, error) {
	result, err := s.repo.Example(ctx)
	if err != nil {
		return 0, fmt.Errorf("query example: %w", err)
	}

	return result, nil
}

func validationError(msg string) error {
	return apperr.New(http.StatusBadRequest, msg, apperr.ErrValidation)
}

func notFoundError(msg string) error {
	return apperr.New(http.StatusNotFound, msg, apperr.ErrNotFound)
}

func conflictError(msg string) error {
	return apperr.New(http.StatusConflict, msg, apperr.ErrConflict)
}

func parseUUID(field, raw string) (pgtype.UUID, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return pgtype.UUID{}, validationError(fmt.Sprintf("%s is required", field))
	}

	var id pgtype.UUID
	if err := id.Scan(trimmed); err != nil || !id.Valid {
		return pgtype.UUID{}, validationError(fmt.Sprintf("invalid %s %q", field, raw))
	}

	return id, nil
}

func newUUID() (pgtype.UUID, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return pgtype.UUID{}, fmt.Errorf("generate uuid: %w", err)
	}

	// RFC 4122 version 4, variant 10xx.
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80

	return pgtype.UUID{Bytes: b, Valid: true}, nil
}

func formatUUID(id pgtype.UUID) string {
	if !id.Valid {
		return ""
	}

	return id.String()
}

func timestampToTime(ts pgtype.Timestamptz) time.Time {
	if !ts.Valid {
		return time.Time{}
	}

	return ts.Time
}

func timestampToTimePtr(ts pgtype.Timestamptz) *time.Time {
	if !ts.Valid {
		return nil
	}

	return new(ts.Time)
}

func cloneRawJSON(raw []byte) json.RawMessage {
	if len(raw) == 0 {
		return nil
	}

	return json.RawMessage(slices.Clone(raw))
}

func normalizeJSONArgs(raw json.RawMessage) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return json.RawMessage("{}"), nil
	}

	if !json.Valid(trimmed) {
		return nil, validationError("arguments_json must be valid JSON")
	}

	return json.RawMessage(slices.Clone(trimmed)), nil
}

func sanitizeOptionalJSON(raw json.RawMessage) []byte {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}

	if json.Valid(trimmed) {
		return slices.Clone(trimmed)
	}

	encoded, err := json.Marshal(string(trimmed))
	if err != nil {
		return nil
	}

	return encoded
}

func hasInversePlan(raw []byte) bool {
	trimmed := bytes.TrimSpace(raw)

	return len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null"))
}

// persistContext returns ctx when still active, or a fresh bounded context
// detached from cancellation so audit/state updates for already-executed work
// can still complete.
func persistContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx.Err() == nil {
		return ctx, func() {}
	}

	return context.WithTimeout(context.WithoutCancel(ctx), persistCleanupTimeout)
}

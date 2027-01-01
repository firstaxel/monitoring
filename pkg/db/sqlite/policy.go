package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	policysqlc "github.com/firstaxel/monitoring/pkg/db/policy/sqlc"
	"github.com/firstaxel/monitoring/pkg/service"
)

const (
	getPolicySQL = `
SELECT tenant_id, config_json, version, updated_at
FROM policies
WHERE tenant_id = ?
`
	upsertPolicySQL = `
INSERT INTO policies (tenant_id, config_json, version, updated_at)
VALUES (?, ?, 1, ?)
ON CONFLICT (tenant_id) DO UPDATE
SET config_json = EXCLUDED.config_json,
    version = policies.version + 1,
    updated_at = EXCLUDED.updated_at
RETURNING tenant_id, config_json, version, updated_at
`
	insertPolicyVersionSQL = `
INSERT INTO policy_versions (id, tenant_id, version, config_json, change_note, created_at)
VALUES (?, ?, ?, ?, ?, ?)
RETURNING id, tenant_id, version, config_json, change_note, created_at
`
	listPolicyVersionsSQL = `
SELECT id, tenant_id, version, config_json, change_note, created_at
FROM policy_versions
WHERE tenant_id = ?
ORDER BY version DESC
`
)

// PolicyRepo is the SQLite-backed implementation of service.PolicyRepository.
type PolicyRepo struct {
	store *Store
	*policyQueries
}

var _ service.PolicyRepository = (*PolicyRepo)(nil)

// InTx runs fn inside an immediate SQLite transaction using a
// transaction-scoped policysqlc.Querier. Because the store uses a single pooled
// connection (MaxOpenConns(1)), callbacks must only invoke methods on the
// passed transaction-scoped Querier (not outer store methods or
// TryAdvisoryLock).
func (r *PolicyRepo) InTx(ctx context.Context, fn func(policysqlc.Querier) error) error {
	if r == nil || r.store == nil {
		return errors.New("sqlite: policy repository store is nil")
	}

	return r.store.withTx(ctx, "sqlite policy", func(tx *sql.Tx) error {
		return fn(&policyQueries{db: tx})
	})
}

type policyQueries struct {
	db dbtx
}

var _ policysqlc.Querier = (*policyQueries)(nil)

func (q *policyQueries) GetPolicy(ctx context.Context, tenantID pgtype.UUID) (policysqlc.Policy, error) {
	row := q.db.QueryRowContext(ctx, getPolicySQL, uuidArg(tenantID))

	return scanPolicy(row)
}

func (q *policyQueries) UpsertPolicy(ctx context.Context, arg policysqlc.UpsertPolicyParams) (policysqlc.Policy, error) {
	row := q.db.QueryRowContext(
		ctx,
		upsertPolicySQL,
		uuidArg(arg.TenantID),
		requiredJSONArg(arg.ConfigJson),
		formatTime(time.Now().UTC()),
	)

	return scanPolicy(row)
}

func (q *policyQueries) InsertPolicyVersion(ctx context.Context, arg policysqlc.InsertPolicyVersionParams) (policysqlc.PolicyVersion, error) {
	row := q.db.QueryRowContext(
		ctx,
		insertPolicyVersionSQL,
		uuidArg(arg.ID),
		uuidArg(arg.TenantID),
		arg.Version,
		requiredJSONArg(arg.ConfigJson),
		nullStringArg(arg.ChangeNote),
		formatTime(time.Now().UTC()),
	)

	return scanPolicyVersion(row)
}

func (q *policyQueries) ListPolicyVersions(ctx context.Context, tenantID pgtype.UUID) ([]policysqlc.PolicyVersion, error) {
	rows, err := q.db.QueryContext(ctx, listPolicyVersionsSQL, uuidArg(tenantID))
	if err != nil {
		return nil, mapError(err)
	}
	defer func() { _ = rows.Close() }()

	var items []policysqlc.PolicyVersion
	for rows.Next() {
		item, scanErr := scanPolicyVersion(rows)
		if scanErr != nil {
			return nil, scanErr
		}

		items = append(items, item)
	}

	if err := rows.Err(); err != nil {
		return nil, mapError(err)
	}

	return items, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanPolicy(s rowScanner) (policysqlc.Policy, error) {
	var (
		tenantID   string
		configJSON string
		version    int32
		updatedAt  string
	)

	if err := s.Scan(&tenantID, &configJSON, &version, &updatedAt); err != nil {
		return policysqlc.Policy{}, mapError(err)
	}

	tid, err := parseUUID(tenantID)
	if err != nil {
		return policysqlc.Policy{}, err
	}

	ts, err := parseTime(updatedAt)
	if err != nil {
		return policysqlc.Policy{}, err
	}

	return policysqlc.Policy{
		TenantID:   tid,
		ConfigJson: requiredJSONBytes(configJSON),
		Version:    version,
		UpdatedAt:  ts,
	}, nil
}

func scanPolicyVersion(s rowScanner) (policysqlc.PolicyVersion, error) {
	var (
		id         string
		tenantID   string
		version    int32
		configJSON string
		changeNote sql.NullString
		createdAt  string
	)

	if err := s.Scan(&id, &tenantID, &version, &configJSON, &changeNote, &createdAt); err != nil {
		return policysqlc.PolicyVersion{}, mapError(err)
	}

	vid, err := parseUUID(id)
	if err != nil {
		return policysqlc.PolicyVersion{}, err
	}

	tid, err := parseUUID(tenantID)
	if err != nil {
		return policysqlc.PolicyVersion{}, err
	}

	ts, err := parseTime(createdAt)
	if err != nil {
		return policysqlc.PolicyVersion{}, err
	}

	return policysqlc.PolicyVersion{
		ID:         vid,
		TenantID:   tid,
		Version:    version,
		ConfigJson: requiredJSONBytes(configJSON),
		ChangeNote: scanNullString(changeNote),
		CreatedAt:  ts,
	}, nil
}

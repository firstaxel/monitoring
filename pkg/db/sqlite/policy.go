package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"slices"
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
	upsertConnectorSecretSQL = `
INSERT INTO connector_secrets (org_id, name, ciphertext, created_at, updated_at)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT (org_id, name) DO UPDATE
SET ciphertext = EXCLUDED.ciphertext,
    updated_at = EXCLUDED.updated_at
RETURNING org_id, name, ciphertext, created_at, updated_at
`
	getConnectorSecretSQL = `
SELECT org_id, name, ciphertext, created_at, updated_at
FROM connector_secrets
WHERE org_id = ? AND name = ?
`
	listConnectorSecretNamesSQL = `
SELECT name
FROM connector_secrets
WHERE org_id = ?
ORDER BY name ASC
`
	deleteConnectorSecretSQL = `
DELETE FROM connector_secrets
WHERE org_id = ? AND name = ?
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

func (q *policyQueries) UpsertConnectorSecret(ctx context.Context, arg policysqlc.UpsertConnectorSecretParams) (policysqlc.ConnectorSecret, error) {
	now := formatTime(time.Now().UTC())
	row := q.db.QueryRowContext(
		ctx,
		upsertConnectorSecretSQL,
		uuidArg(arg.OrgID),
		arg.Name,
		arg.Ciphertext,
		now,
		now,
	)

	return scanConnectorSecret(row)
}

func (q *policyQueries) GetConnectorSecret(ctx context.Context, arg policysqlc.GetConnectorSecretParams) (policysqlc.ConnectorSecret, error) {
	row := q.db.QueryRowContext(ctx, getConnectorSecretSQL, uuidArg(arg.OrgID), arg.Name)

	return scanConnectorSecret(row)
}

func (q *policyQueries) ListConnectorSecretNames(ctx context.Context, orgID pgtype.UUID) ([]string, error) {
	rows, err := q.db.QueryContext(ctx, listConnectorSecretNamesSQL, uuidArg(orgID))
	if err != nil {
		return nil, mapError(err)
	}
	defer func() { _ = rows.Close() }()

	var items []string
	for rows.Next() {
		var name string
		if scanErr := rows.Scan(&name); scanErr != nil {
			return nil, mapError(scanErr)
		}

		items = append(items, name)
	}

	if err := rows.Err(); err != nil {
		return nil, mapError(err)
	}

	return items, nil
}

func (q *policyQueries) DeleteConnectorSecret(ctx context.Context, arg policysqlc.DeleteConnectorSecretParams) (int64, error) {
	res, err := q.db.ExecContext(ctx, deleteConnectorSecretSQL, uuidArg(arg.OrgID), arg.Name)
	if err != nil {
		return 0, mapError(err)
	}

	affected, err := res.RowsAffected()
	if err != nil {
		return 0, mapError(err)
	}

	return affected, nil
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

func scanConnectorSecret(s rowScanner) (policysqlc.ConnectorSecret, error) {
	var (
		orgID      string
		name       string
		ciphertext []byte
		createdAt  string
		updatedAt  string
	)

	if err := s.Scan(&orgID, &name, &ciphertext, &createdAt, &updatedAt); err != nil {
		return policysqlc.ConnectorSecret{}, mapError(err)
	}

	oid, err := parseUUID(orgID)
	if err != nil {
		return policysqlc.ConnectorSecret{}, err
	}

	created, err := parseTime(createdAt)
	if err != nil {
		return policysqlc.ConnectorSecret{}, err
	}

	updated, err := parseTime(updatedAt)
	if err != nil {
		return policysqlc.ConnectorSecret{}, err
	}

	return policysqlc.ConnectorSecret{
		OrgID:      oid,
		Name:       name,
		Ciphertext: slices.Clone(ciphertext),
		CreatedAt:  created,
		UpdatedAt:  updated,
	}, nil
}

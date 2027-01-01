package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	journalsqlc "github.com/firstaxel/monitoring/pkg/db/journal/sqlc"
	"github.com/firstaxel/monitoring/pkg/service"
)

const (
	createRunSQL = `
INSERT INTO runs (id, tenant_id, client_name, target_command, dry_run, status, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?)
RETURNING id, tenant_id, client_name, target_command, dry_run, status, created_at
`
	getRunSQL = `
SELECT id, tenant_id, client_name, target_command, dry_run, status, created_at
FROM runs
WHERE id = ? AND tenant_id = ?
`
	listRunsWithCountsSQL = `
SELECT
    r.id,
    r.tenant_id,
    r.client_name,
    r.target_command,
    r.dry_run,
    r.status,
    r.created_at,
    COUNT(a.id) AS total_actions,
    COUNT(a.id) FILTER (WHERE a.classification = 'REVERSIBLE') AS reversible_actions,
    COUNT(a.id) FILTER (WHERE a.status = 'BLOCKED') AS blocked_actions,
    COUNT(a.id) FILTER (WHERE a.status = 'ROLLED_BACK') AS rolled_back_actions
FROM runs r
LEFT JOIN actions a ON a.run_id = r.id
WHERE r.tenant_id = ?
GROUP BY r.id
ORDER BY r.created_at DESC
LIMIT ? OFFSET ?
`
	updateRunStatusSQL = `
UPDATE runs
SET status = ?
WHERE id = ? AND tenant_id = ?
RETURNING id, tenant_id, client_name, target_command, dry_run, status, created_at
`
	getDashboardStatsSQL = `
SELECT
    COUNT(DISTINCT r.id) FILTER (WHERE r.status = 'ACTIVE') AS active_runs,
    COUNT(a.id) FILTER (WHERE a.status = 'BLOCKED') AS blocked_actions,
    COUNT(a.id) FILTER (WHERE a.classification = 'REVERSIBLE') AS reversible_writes,
    COUNT(a.id) FILTER (WHERE a.status = 'ROLLED_BACK') AS rolled_back_actions
FROM runs r
LEFT JOIN actions a ON a.run_id = r.id
WHERE r.tenant_id = ?
`
	createActionSQL = `
INSERT INTO actions (
    id,
    run_id,
    seq_num,
    tool_name,
    adapter_name,
    classification,
    arguments_json,
    before_state_json,
    after_state_json,
    inverse_plan_json,
    status,
    error_message,
    created_at
)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
RETURNING id, run_id, seq_num, tool_name, adapter_name, classification, arguments_json, before_state_json, after_state_json, inverse_plan_json, status, error_message, created_at, rolled_back_at, snapshots_pruned_at
`
	nextActionSeqNumSQL = `
SELECT CAST(COALESCE(MAX(seq_num), 0) AS INTEGER) + 1 AS next_seq_num
FROM actions
WHERE run_id = ?
`
	listActionsByRunSQL = `
SELECT
    id,
    run_id,
    seq_num,
    tool_name,
    adapter_name,
    classification,
    arguments_json,
    before_state_json,
    after_state_json,
    inverse_plan_json,
    status,
    error_message,
    created_at,
    rolled_back_at,
    snapshots_pruned_at
FROM actions
WHERE run_id = ?
ORDER BY seq_num ASC
`
	listRollbackCandidatesSQL = `
SELECT
    id,
    run_id,
    seq_num,
    tool_name,
    adapter_name,
    classification,
    arguments_json,
    before_state_json,
    after_state_json,
    inverse_plan_json,
    status,
    error_message,
    created_at,
    rolled_back_at,
    snapshots_pruned_at
FROM actions
WHERE run_id = ?
  AND status IN ('EXECUTED', 'ROLLBACK_FAILED')
  AND classification = 'REVERSIBLE'
ORDER BY seq_num DESC
`
	listRollbackCandidatesAfterSeqSQL = `
SELECT
    id,
    run_id,
    seq_num,
    tool_name,
    adapter_name,
    classification,
    arguments_json,
    before_state_json,
    after_state_json,
    inverse_plan_json,
    status,
    error_message,
    created_at,
    rolled_back_at,
    snapshots_pruned_at
FROM actions
WHERE run_id = ?
  AND seq_num > ?
  AND status IN ('EXECUTED', 'ROLLBACK_FAILED')
  AND classification = 'REVERSIBLE'
ORDER BY seq_num DESC
`
	markActionRolledBackSQL = `
UPDATE actions
SET status = 'ROLLED_BACK',
    rolled_back_at = ?,
    error_message = NULL
WHERE id = ?
RETURNING id, run_id, seq_num, tool_name, adapter_name, classification, arguments_json, before_state_json, after_state_json, inverse_plan_json, status, error_message, created_at, rolled_back_at, snapshots_pruned_at
`
	markActionRollbackFailedSQL = `
UPDATE actions
SET status = 'ROLLBACK_FAILED',
    error_message = ?
WHERE id = ?
RETURNING id, run_id, seq_num, tool_name, adapter_name, classification, arguments_json, before_state_json, after_state_json, inverse_plan_json, status, error_message, created_at, rolled_back_at, snapshots_pruned_at
`
	listTenantIDsWithUnprunedSnapshotsSQL = `
SELECT DISTINCT r.tenant_id
FROM runs r
JOIN actions a ON a.run_id = r.id
WHERE a.snapshots_pruned_at IS NULL
  AND (
      a.before_state_json IS NOT NULL
      OR a.after_state_json IS NOT NULL
      OR a.inverse_plan_json IS NOT NULL
  )
ORDER BY r.tenant_id ASC
`
	pruneExpiredActionSnapshotsSQL = `
UPDATE actions
SET before_state_json = NULL,
    after_state_json = NULL,
    inverse_plan_json = NULL,
    snapshots_pruned_at = ?
WHERE run_id IN (SELECT id FROM runs WHERE tenant_id = ?)
  AND created_at < ?
  AND snapshots_pruned_at IS NULL
  AND (
      before_state_json IS NOT NULL
      OR after_state_json IS NOT NULL
      OR inverse_plan_json IS NOT NULL
  )
`
)

// JournalRepo is the SQLite-backed implementation of service.JournalRepository.
type JournalRepo struct {
	store *Store
	*journalQueries
}

var _ service.JournalRepository = (*JournalRepo)(nil)

// InTx runs fn inside an immediate SQLite transaction using a
// transaction-scoped journalsqlc.Querier. Because the store uses a single
// pooled connection (MaxOpenConns(1)), callbacks must only invoke methods on
// the passed transaction-scoped Querier (not outer store methods or
// TryAdvisoryLock).
func (r *JournalRepo) InTx(ctx context.Context, fn func(journalsqlc.Querier) error) error {
	if r == nil || r.store == nil {
		return errors.New("sqlite: journal repository store is nil")
	}

	return r.store.withTx(ctx, "sqlite journal", func(tx *sql.Tx) error {
		return fn(&journalQueries{db: tx})
	})
}

// TryAdvisoryLock delegates to the underlying Store's advisory lock manager.
func (r *JournalRepo) TryAdvisoryLock(ctx context.Context, key int64) (unlock func() error, locked bool, err error) {
	if r == nil || r.store == nil {
		return nil, false, errors.New("sqlite: journal repository store is nil")
	}

	return r.store.TryAdvisoryLock(ctx, key)
}

type journalQueries struct {
	db dbtx
}

var _ journalsqlc.Querier = (*journalQueries)(nil)

func (q *journalQueries) CreateRun(ctx context.Context, arg journalsqlc.CreateRunParams) (journalsqlc.Run, error) {
	row := q.db.QueryRowContext(
		ctx,
		createRunSQL,
		uuidArg(arg.ID),
		uuidArg(arg.TenantID),
		arg.ClientName,
		arg.TargetCommand,
		boolToInt(arg.DryRun),
		arg.Status,
		formatTime(time.Now().UTC()),
	)

	return scanRun(row)
}

func (q *journalQueries) GetRun(ctx context.Context, arg journalsqlc.GetRunParams) (journalsqlc.Run, error) {
	row := q.db.QueryRowContext(ctx, getRunSQL, uuidArg(arg.ID), uuidArg(arg.TenantID))

	return scanRun(row)
}

func (q *journalQueries) ListRunsWithCounts(ctx context.Context, arg journalsqlc.ListRunsWithCountsParams) ([]journalsqlc.ListRunsWithCountsRow, error) {
	rows, err := q.db.QueryContext(ctx, listRunsWithCountsSQL, uuidArg(arg.TenantID), arg.Limit, arg.Offset)
	if err != nil {
		return nil, mapError(err)
	}
	defer func() { _ = rows.Close() }()

	var items []journalsqlc.ListRunsWithCountsRow
	for rows.Next() {
		item, scanErr := scanRunWithCounts(rows)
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

func (q *journalQueries) UpdateRunStatus(ctx context.Context, arg journalsqlc.UpdateRunStatusParams) (journalsqlc.Run, error) {
	row := q.db.QueryRowContext(ctx, updateRunStatusSQL, arg.Status, uuidArg(arg.ID), uuidArg(arg.TenantID))

	return scanRun(row)
}

func (q *journalQueries) GetDashboardStats(ctx context.Context, tenantID pgtype.UUID) (journalsqlc.GetDashboardStatsRow, error) {
	var stats journalsqlc.GetDashboardStatsRow
	err := q.db.QueryRowContext(ctx, getDashboardStatsSQL, uuidArg(tenantID)).Scan(
		&stats.ActiveRuns,
		&stats.BlockedActions,
		&stats.ReversibleWrites,
		&stats.RolledBackActions,
	)

	return stats, mapError(err)
}

func (q *journalQueries) CreateAction(ctx context.Context, arg journalsqlc.CreateActionParams) (journalsqlc.Action, error) {
	row := q.db.QueryRowContext(
		ctx,
		createActionSQL,
		uuidArg(arg.ID),
		uuidArg(arg.RunID),
		arg.SeqNum,
		arg.ToolName,
		arg.AdapterName,
		arg.Classification,
		requiredJSONArg(arg.ArgumentsJson),
		optionalJSONArg(arg.BeforeStateJson),
		optionalJSONArg(arg.AfterStateJson),
		optionalJSONArg(arg.InversePlanJson),
		arg.Status,
		nullStringArg(arg.ErrorMessage),
		formatTime(time.Now().UTC()),
	)

	return scanAction(row)
}

func (q *journalQueries) NextActionSeqNum(ctx context.Context, runID pgtype.UUID) (int32, error) {
	var nextSeqNum int32
	err := q.db.QueryRowContext(ctx, nextActionSeqNumSQL, uuidArg(runID)).Scan(&nextSeqNum)

	return nextSeqNum, mapError(err)
}

func (q *journalQueries) ListActionsByRun(ctx context.Context, runID pgtype.UUID) ([]journalsqlc.Action, error) {
	return q.queryActions(ctx, listActionsByRunSQL, uuidArg(runID))
}

func (q *journalQueries) ListRollbackCandidates(ctx context.Context, runID pgtype.UUID) ([]journalsqlc.Action, error) {
	return q.queryActions(ctx, listRollbackCandidatesSQL, uuidArg(runID))
}

func (q *journalQueries) ListRollbackCandidatesAfterSeq(ctx context.Context, arg journalsqlc.ListRollbackCandidatesAfterSeqParams) ([]journalsqlc.Action, error) {
	return q.queryActions(ctx, listRollbackCandidatesAfterSeqSQL, uuidArg(arg.RunID), arg.SeqNum)
}

func (q *journalQueries) MarkActionRolledBack(ctx context.Context, id pgtype.UUID) (journalsqlc.Action, error) {
	row := q.db.QueryRowContext(ctx, markActionRolledBackSQL, formatTime(time.Now().UTC()), uuidArg(id))

	return scanAction(row)
}

func (q *journalQueries) MarkActionRollbackFailed(ctx context.Context, arg journalsqlc.MarkActionRollbackFailedParams) (journalsqlc.Action, error) {
	row := q.db.QueryRowContext(ctx, markActionRollbackFailedSQL, nullStringArg(arg.ErrorMessage), uuidArg(arg.ID))

	return scanAction(row)
}

func (q *journalQueries) ListTenantIDsWithUnprunedSnapshots(ctx context.Context) ([]pgtype.UUID, error) {
	rows, err := q.db.QueryContext(ctx, listTenantIDsWithUnprunedSnapshotsSQL)
	if err != nil {
		return nil, mapError(err)
	}
	defer func() { _ = rows.Close() }()

	var tenantIDs []pgtype.UUID
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, mapError(err)
		}

		tid, err := parseUUID(raw)
		if err != nil {
			return nil, err
		}

		tenantIDs = append(tenantIDs, tid)
	}

	if err := rows.Err(); err != nil {
		return nil, mapError(err)
	}

	return tenantIDs, nil
}

func (q *journalQueries) PruneExpiredActionSnapshots(ctx context.Context, arg journalsqlc.PruneExpiredActionSnapshotsParams) (int64, error) {
	if !arg.TenantID.Valid || !arg.CreatedAt.Valid {
		return 0, nil
	}

	res, err := q.db.ExecContext(
		ctx,
		pruneExpiredActionSnapshotsSQL,
		formatTime(time.Now().UTC()),
		uuidArg(arg.TenantID),
		formatTime(arg.CreatedAt.Time),
	)
	if err != nil {
		return 0, mapError(err)
	}

	affected, err := res.RowsAffected()
	if err != nil {
		return 0, mapError(err)
	}

	return affected, nil
}

func (q *journalQueries) queryActions(ctx context.Context, query string, args ...any) ([]journalsqlc.Action, error) {
	rows, err := q.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, mapError(err)
	}
	defer func() { _ = rows.Close() }()

	var items []journalsqlc.Action
	for rows.Next() {
		item, scanErr := scanAction(rows)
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

func scanRun(s rowScanner) (journalsqlc.Run, error) {
	var (
		id            string
		tenantID      string
		clientName    string
		targetCommand string
		dryRun        int64
		status        string
		createdAt     string
	)

	if err := s.Scan(&id, &tenantID, &clientName, &targetCommand, &dryRun, &status, &createdAt); err != nil {
		return journalsqlc.Run{}, mapError(err)
	}

	rid, err := parseUUID(id)
	if err != nil {
		return journalsqlc.Run{}, err
	}

	tid, err := parseUUID(tenantID)
	if err != nil {
		return journalsqlc.Run{}, err
	}

	ts, err := parseTime(createdAt)
	if err != nil {
		return journalsqlc.Run{}, err
	}

	return journalsqlc.Run{
		ID:            rid,
		TenantID:      tid,
		ClientName:    clientName,
		TargetCommand: targetCommand,
		DryRun:        dryRun != 0,
		Status:        status,
		CreatedAt:     ts,
	}, nil
}

func scanRunWithCounts(s rowScanner) (journalsqlc.ListRunsWithCountsRow, error) {
	var (
		id                string
		tenantID          string
		clientName        string
		targetCommand     string
		dryRun            int64
		status            string
		createdAt         string
		totalActions      int64
		reversibleActions int64
		blockedActions    int64
		rolledBackActions int64
	)

	if err := s.Scan(
		&id,
		&tenantID,
		&clientName,
		&targetCommand,
		&dryRun,
		&status,
		&createdAt,
		&totalActions,
		&reversibleActions,
		&blockedActions,
		&rolledBackActions,
	); err != nil {
		return journalsqlc.ListRunsWithCountsRow{}, mapError(err)
	}

	rid, err := parseUUID(id)
	if err != nil {
		return journalsqlc.ListRunsWithCountsRow{}, err
	}

	tid, err := parseUUID(tenantID)
	if err != nil {
		return journalsqlc.ListRunsWithCountsRow{}, err
	}

	ts, err := parseTime(createdAt)
	if err != nil {
		return journalsqlc.ListRunsWithCountsRow{}, err
	}

	return journalsqlc.ListRunsWithCountsRow{
		ID:                rid,
		TenantID:          tid,
		ClientName:        clientName,
		TargetCommand:     targetCommand,
		DryRun:            dryRun != 0,
		Status:            status,
		CreatedAt:         ts,
		TotalActions:      totalActions,
		ReversibleActions: reversibleActions,
		BlockedActions:    blockedActions,
		RolledBackActions: rolledBackActions,
	}, nil
}

func scanAction(s rowScanner) (journalsqlc.Action, error) {
	var (
		id                string
		runID             string
		seqNum            int32
		toolName          string
		adapterName       string
		classification    string
		argumentsJSON     string
		beforeStateJSON   sql.NullString
		afterStateJSON    sql.NullString
		inversePlanJSON   sql.NullString
		status            string
		errorMessage      sql.NullString
		createdAt         string
		rolledBackAt      sql.NullString
		snapshotsPrunedAt sql.NullString
	)

	if err := s.Scan(
		&id,
		&runID,
		&seqNum,
		&toolName,
		&adapterName,
		&classification,
		&argumentsJSON,
		&beforeStateJSON,
		&afterStateJSON,
		&inversePlanJSON,
		&status,
		&errorMessage,
		&createdAt,
		&rolledBackAt,
		&snapshotsPrunedAt,
	); err != nil {
		return journalsqlc.Action{}, mapError(err)
	}

	aid, err := parseUUID(id)
	if err != nil {
		return journalsqlc.Action{}, err
	}

	rid, err := parseUUID(runID)
	if err != nil {
		return journalsqlc.Action{}, err
	}

	createdTS, err := parseTime(createdAt)
	if err != nil {
		return journalsqlc.Action{}, err
	}

	rolledBackTS, err := parseNullableTime(rolledBackAt)
	if err != nil {
		return journalsqlc.Action{}, err
	}

	snapshotsPrunedTS, err := parseNullableTime(snapshotsPrunedAt)
	if err != nil {
		return journalsqlc.Action{}, err
	}

	return journalsqlc.Action{
		ID:                aid,
		RunID:             rid,
		SeqNum:            seqNum,
		ToolName:          toolName,
		AdapterName:       adapterName,
		Classification:    classification,
		ArgumentsJson:     requiredJSONBytes(argumentsJSON),
		BeforeStateJson:   optionalJSONBytes(beforeStateJSON),
		AfterStateJson:    optionalJSONBytes(afterStateJSON),
		InversePlanJson:   optionalJSONBytes(inversePlanJSON),
		Status:            status,
		ErrorMessage:      scanNullString(errorMessage),
		CreatedAt:         createdTS,
		RolledBackAt:      rolledBackTS,
		SnapshotsPrunedAt: snapshotsPrunedTS,
	}, nil
}

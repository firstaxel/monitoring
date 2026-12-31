package adapter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/firstaxel/monitoring/pkg/policy"
)

const (
	postgresAdapterName = "postgres"
	maxSnapshotRows     = 1000

	pgOpInsert = "INSERT"
	pgOpUpdate = "UPDATE"
	pgOpDelete = "DELETE"

	pgActionDeleteRows = "delete_rows"
	pgActionUpdateRows = "update_rows"
	pgActionInsertRows = "insert_rows"
)

var (
	defaultPostgresTools = map[string]struct{}{
		"query":       {},
		"execute_sql": {},
		"run_sql":     {},
		"sql":         {},
	}

	sqlArgKeys = []string{
		"sql",
		"query",
		"statement",
	}
)

// Postgres is a connector adapter that snapshots affected rows before and after
// single-statement PostgreSQL DML (INSERT, UPDATE, DELETE) calls and executes
// parameterized inverse SQL inside a transaction on rollback.
type Postgres struct {
	pool         *pgxpool.Pool
	toolPatterns []string
}

var (
	_ ConnectorAdapter = (*Postgres)(nil)
	_ Describer        = (*Postgres)(nil)
	_ Toggleable       = (*Postgres)(nil)
)

type pgSnapshot struct {
	Operation             string               `json:"operation"`
	Schema                string               `json:"schema"`
	Table                 string               `json:"table"`
	PrimaryKeys           []string             `json:"primary_keys"`
	Columns               []string             `json:"columns"`
	OverridingSystemValue bool                 `json:"overriding_system_value,omitempty"`
	Rows                  []map[string]*string `json:"rows"`
	ExplicitPKs           []map[string]string  `json:"explicit_pks,omitempty"`
	ReturningCols         map[string]string    `json:"returning_cols,omitempty"`
}

type pgInversePlan struct {
	Adapter               string               `json:"adapter"`
	Action                string               `json:"action"`
	Schema                string               `json:"schema"`
	Table                 string               `json:"table"`
	PrimaryKeys           []string             `json:"primary_keys"`
	Columns               []string             `json:"columns,omitempty"`
	OverridingSystemValue bool                 `json:"overriding_system_value,omitempty"`
	Rows                  []map[string]*string `json:"rows"`
}

type pgTableMeta struct {
	oid               uint32
	schema            string
	table             string
	primaryKeys       []string
	allColumns        []string
	writableColumns   []string
	hasAlwaysIdentity bool
}

// NewPostgres connects to targetDatabaseURL via pgxpool, verifies connectivity
// with Ping, and returns a configured Postgres target adapter.
func NewPostgres(ctx context.Context, targetDatabaseURL string, cfg policy.PostgresConfig) (*Postgres, error) {
	if strings.TrimSpace(targetDatabaseURL) == "" {
		return nil, errors.New("postgres adapter: target database URL must not be empty")
	}

	pool, err := pgxpool.New(ctx, targetDatabaseURL)
	if err != nil {
		return nil, fmt.Errorf("postgres adapter: create connection pool: %w", err)
	}

	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("postgres adapter: ping target database: %w", err)
	}

	return &Postgres{
		pool:         pool,
		toolPatterns: slices.Clone(cfg.ToolPatterns),
	}, nil
}

// WithConfig returns a lightweight copy of the Postgres adapter sharing the
// same connection pool with updated tool patterns from cfg. Returns nil if p
// is nil.
func (p *Postgres) WithConfig(cfg policy.PostgresConfig) *Postgres {
	if p == nil {
		return nil
	}

	return &Postgres{
		pool:         p.pool,
		toolPatterns: slices.Clone(cfg.ToolPatterns),
	}
}

// Close releases the underlying pgxpool resources. Calling Close on a nil
// adapter or an adapter with a nil pool is a no-op.
func (p *Postgres) Close() {
	if p == nil || p.pool == nil {
		return
	}
	p.pool.Close()
}

// Name returns the adapter identifier.
func (*Postgres) Name() string {
	return postgresAdapterName
}

// Description returns a human-readable summary of the adapter.
func (*Postgres) Description() string {
	return "Snapshots and rolls back single-statement PostgreSQL INSERT, UPDATE, and DELETE queries on primary-keyed tables"
}

// Enabled reports whether the adapter has an active target database pool.
func (p *Postgres) Enabled() bool {
	return p != nil && p.pool != nil
}

// CanHandle reports whether the adapter is enabled, toolName matches configured
// patterns (or default SQL tool names), and args contains a non-empty SQL field.
func (p *Postgres) CanHandle(toolName string, args json.RawMessage) bool {
	if !p.Enabled() {
		return false
	}
	if !p.matchesTool(toolName) {
		return false
	}
	_, ok := extractSQLArg(args)
	return ok
}

// CaptureBeforeState parses and validates the SQL write statement, introspects
// the target table's primary key, and snapshots affected rows inside a
// read-only transaction before tool execution.
func (p *Postgres) CaptureBeforeState(ctx context.Context, _ string, args json.RawMessage) (json.RawMessage, error) {
	if !p.Enabled() {
		return nil, errors.New("postgres adapter: adapter is not enabled")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	sqlText, ok := extractSQLArg(args)
	if !ok {
		return nil, errors.New("postgres adapter: missing non-empty SQL argument")
	}

	stmt, err := parseWriteSQL(sqlText)
	if err != nil {
		return nil, err
	}

	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, fmt.Errorf("postgres adapter: begin read-only transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	meta, err := introspectTable(ctx, tx, stmt.schema, stmt.table)
	if err != nil {
		return nil, err
	}

	snap := pgSnapshot{
		Operation:             stmt.op,
		Schema:                meta.schema,
		Table:                 meta.table,
		PrimaryKeys:           meta.primaryKeys,
		Columns:               meta.writableColumns,
		OverridingSystemValue: meta.hasAlwaysIdentity,
	}

	switch stmt.op {
	case pgOpInsert:
		explicitPKs, hasExplicitPKs, err := resolveInsertExplicitPKs(stmt, meta)
		if err != nil {
			return nil, err
		}
		returningCols, hasReturningPKs := resolveReturningPKs(stmt, meta.primaryKeys)
		if !hasExplicitPKs && !hasReturningPKs {
			return nil, fmt.Errorf(
				"postgres adapter: INSERT on %s must either provide explicit literal values for all primary key columns (%s) or include RETURNING covering them",
				formatTableName(meta.schema, meta.table),
				strings.Join(meta.primaryKeys, ", "),
			)
		}

		if hasExplicitPKs {
			if len(explicitPKs) > maxSnapshotRows {
				return nil, fmt.Errorf("postgres adapter: INSERT specifies %d rows, exceeding max snapshot limit %d", len(explicitPKs), maxSnapshotRows)
			}
			rows, err := selectRowsByPKs(ctx, tx, meta.schema, meta.table, meta.primaryKeys, explicitPKs)
			if err != nil {
				return nil, err
			}
			snap.Rows = rows
			snap.ExplicitPKs = explicitPKs
		} else {
			snap.Rows = []map[string]*string{}
		}
		if hasReturningPKs {
			snap.ReturningCols = returningCols
		}

	case pgOpUpdate:
		if err := validateUpdateTargets(stmt, meta); err != nil {
			return nil, err
		}
		rows, err := selectRowsByWhere(ctx, tx, meta.schema, meta.table, stmt.only, stmt.alias, stmt.whereSQL)
		if err != nil {
			return nil, err
		}
		snap.Rows = rows

	case pgOpDelete:
		rows, err := selectRowsByWhere(ctx, tx, meta.schema, meta.table, stmt.only, stmt.alias, stmt.whereSQL)
		if err != nil {
			return nil, err
		}
		snap.Rows = rows

	default:
		return nil, fmt.Errorf("postgres adapter: unsupported SQL operation %q", stmt.op)
	}

	return marshalPGSnapshot(snap)
}

// CaptureAfterState re-queries affected rows inside a read-only transaction
// after tool execution. For INSERT statements it extracts primary keys from
// explicit VALUES literals or RETURNING output in toolResult.
func (p *Postgres) CaptureAfterState(ctx context.Context, _ string, args json.RawMessage, toolResult json.RawMessage) (json.RawMessage, error) {
	if !p.Enabled() {
		return nil, errors.New("postgres adapter: adapter is not enabled")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	sqlText, ok := extractSQLArg(args)
	if !ok {
		return nil, errors.New("postgres adapter: missing non-empty SQL argument")
	}

	stmt, err := parseWriteSQL(sqlText)
	if err != nil {
		return nil, err
	}

	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, fmt.Errorf("postgres adapter: begin read-only transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	meta, err := introspectTable(ctx, tx, stmt.schema, stmt.table)
	if err != nil {
		return nil, err
	}

	snap := pgSnapshot{
		Operation:             stmt.op,
		Schema:                meta.schema,
		Table:                 meta.table,
		PrimaryKeys:           meta.primaryKeys,
		Columns:               meta.writableColumns,
		OverridingSystemValue: meta.hasAlwaysIdentity,
		Rows:                  []map[string]*string{},
	}

	switch stmt.op {
	case pgOpInsert:
		explicitPKs, hasExplicitPKs, err := resolveInsertExplicitPKs(stmt, meta)
		if err != nil {
			return nil, err
		}
		returningCols, hasReturningPKs := resolveReturningPKs(stmt, meta.primaryKeys)

		var pks []map[string]string
		if hasReturningPKs {
			pks = extractPKsFromToolResult(toolResult, meta.primaryKeys, returningCols)
			snap.ReturningCols = returningCols
		}
		if len(pks) == 0 && hasExplicitPKs {
			pks = explicitPKs
		}
		if hasExplicitPKs {
			snap.ExplicitPKs = explicitPKs
		}

		if len(pks) > 0 {
			pks = dedupePKTuples(pks, meta.primaryKeys)
			if len(pks) > maxSnapshotRows {
				return nil, fmt.Errorf("postgres adapter: INSERT affected %d rows, exceeding max snapshot limit %d", len(pks), maxSnapshotRows)
			}
			rows, err := selectRowsByPKs(ctx, tx, meta.schema, meta.table, meta.primaryKeys, pks)
			if err != nil {
				return nil, err
			}
			snap.Rows = rows
		}

	case pgOpUpdate:
		returningCols, hasReturningPKs := resolveReturningPKs(stmt, meta.primaryKeys)
		if hasReturningPKs {
			pks := dedupePKTuples(extractPKsFromToolResult(toolResult, meta.primaryKeys, returningCols), meta.primaryKeys)
			if len(pks) > 0 {
				if len(pks) > maxSnapshotRows {
					return nil, fmt.Errorf("postgres adapter: UPDATE affected %d rows, exceeding max snapshot limit %d", len(pks), maxSnapshotRows)
				}
				rows, err := selectRowsByPKs(ctx, tx, meta.schema, meta.table, meta.primaryKeys, pks)
				if err != nil {
					return nil, err
				}
				snap.Rows = rows
				return marshalPGSnapshot(snap)
			}
		}

		rows, err := selectRowsByWhere(ctx, tx, meta.schema, meta.table, stmt.only, stmt.alias, stmt.whereSQL)
		if err != nil {
			return nil, err
		}
		snap.Rows = rows

	case pgOpDelete:
		rows, err := selectRowsByWhere(ctx, tx, meta.schema, meta.table, stmt.only, stmt.alias, stmt.whereSQL)
		if err != nil {
			return nil, err
		}
		snap.Rows = rows

	default:
		return nil, fmt.Errorf("postgres adapter: unsupported SQL operation %q", stmt.op)
	}

	return marshalPGSnapshot(snap)
}

// BuildInversePlan constructs a structured inverse rollback plan from captured
// beforeState and afterState snapshots.
func (*Postgres) BuildInversePlan(_ string, _ json.RawMessage, beforeState json.RawMessage, afterState json.RawMessage) (json.RawMessage, error) {
	if len(beforeState) == 0 {
		return nil, errors.New("postgres adapter: before_state is required to build inverse plan")
	}

	var before pgSnapshot
	if err := json.Unmarshal(beforeState, &before); err != nil {
		return nil, fmt.Errorf("postgres adapter: decode before_state: %w", err)
	}
	if before.Table == "" {
		return nil, errors.New("postgres adapter: before_state missing table")
	}
	if len(before.PrimaryKeys) == 0 {
		return nil, errors.New("postgres adapter: before_state missing primary_keys")
	}

	switch before.Operation {
	case pgOpInsert:
		existingPKs := make(map[string]struct{}, len(before.Rows))
		for _, row := range before.Rows {
			if key, ok := rowPKSignature(row, before.PrimaryKeys); ok {
				existingPKs[key] = struct{}{}
			}
		}

		insertedPKRows := extractInsertedPKRows(before, afterState, existingPKs)
		if len(insertedPKRows) == 0 {
			return nil, nil
		}

		return marshalPGPlan(pgInversePlan{
			Adapter:     postgresAdapterName,
			Action:      pgActionDeleteRows,
			Schema:      before.Schema,
			Table:       before.Table,
			PrimaryKeys: before.PrimaryKeys,
			Rows:        insertedPKRows,
		})

	case pgOpUpdate:
		if len(before.Rows) == 0 {
			return nil, nil
		}
		nonPKCols := nonPrimaryKeyColumns(before.Columns, before.PrimaryKeys, before.Rows[0])
		if len(nonPKCols) == 0 {
			return nil, fmt.Errorf(
				"postgres adapter: table %s has no writable non-primary-key columns to restore",
				formatTableName(before.Schema, before.Table),
			)
		}

		return marshalPGPlan(pgInversePlan{
			Adapter:     postgresAdapterName,
			Action:      pgActionUpdateRows,
			Schema:      before.Schema,
			Table:       before.Table,
			PrimaryKeys: before.PrimaryKeys,
			Columns:     before.Columns,
			Rows:        before.Rows,
		})

	case pgOpDelete:
		if len(before.Rows) == 0 {
			return nil, nil
		}

		return marshalPGPlan(pgInversePlan{
			Adapter:               postgresAdapterName,
			Action:                pgActionInsertRows,
			Schema:                before.Schema,
			Table:                 before.Table,
			PrimaryKeys:           before.PrimaryKeys,
			Columns:               before.Columns,
			OverridingSystemValue: before.OverridingSystemValue,
			Rows:                  before.Rows,
		})

	default:
		return nil, fmt.Errorf("postgres adapter: unsupported operation %q in before_state", before.Operation)
	}
}

// ExecuteRollback replays all inverse SQL operations inside a single target-DB
// transaction, quoting all identifiers via pgx.Identifier.Sanitize and passing
// all values strictly as query parameters.
func (p *Postgres) ExecuteRollback(ctx context.Context, inversePlan json.RawMessage) error {
	if !p.Enabled() {
		return errors.New("postgres adapter: adapter is not enabled")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(inversePlan) == 0 {
		return errors.New("postgres adapter: inverse_plan is empty")
	}

	var plan pgInversePlan
	if err := json.Unmarshal(inversePlan, &plan); err != nil {
		return fmt.Errorf("postgres adapter: decode inverse_plan: %w", err)
	}
	if plan.Table == "" {
		return errors.New("postgres adapter: inverse_plan missing table")
	}
	if len(plan.PrimaryKeys) == 0 {
		return errors.New("postgres adapter: inverse_plan missing primary_keys")
	}
	if len(plan.Rows) == 0 {
		return nil
	}

	tableIdent := sanitizeTableIdentifier(plan.Schema, plan.Table)

	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("postgres adapter: begin rollback transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	for i, row := range plan.Rows {
		stmtSQL, params, err := buildInverseSQL(plan.Action, tableIdent, plan.PrimaryKeys, plan.Columns, plan.OverridingSystemValue, row)
		if err != nil {
			return fmt.Errorf("postgres adapter: build rollback statement for row %d: %w", i, err)
		}

		execArgs := make([]any, 0, len(params)+1)
		execArgs = append(execArgs, pgx.QueryExecModeDescribeExec)
		execArgs = append(execArgs, params...)

		if _, err := tx.Exec(ctx, stmtSQL, execArgs...); err != nil {
			return fmt.Errorf("postgres adapter: execute rollback statement for row %d: %w", i, err)
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("postgres adapter: commit rollback transaction: %w", err)
	}
	return nil
}

func (p *Postgres) matchesTool(toolName string) bool {
	if len(p.toolPatterns) == 0 {
		_, ok := defaultPostgresTools[strings.ToLower(strings.TrimSpace(toolName))]
		return ok
	}

	for _, pattern := range p.toolPatterns {
		if matched, err := path.Match(pattern, toolName); err == nil && matched {
			return true
		}
	}
	return false
}

func extractSQLArg(args json.RawMessage) (string, bool) {
	if len(args) == 0 {
		return "", false
	}

	var obj map[string]any
	if err := json.Unmarshal(args, &obj); err != nil {
		return "", false
	}

	for _, key := range sqlArgKeys {
		raw, exists := obj[key]
		if !exists {
			continue
		}
		if s, ok := raw.(string); ok && strings.TrimSpace(s) != "" {
			return s, true
		}
	}
	return "", false
}

func introspectTable(ctx context.Context, tx pgx.Tx, schema, table string) (pgTableMeta, error) {
	var (
		oid            uint32
		resolvedSchema string
		resolvedTable  string
		err            error
	)

	if schema != "" {
		err = tx.QueryRow(ctx, `
			SELECT c.oid, n.nspname, c.relname
			FROM pg_catalog.pg_class c
			JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
			WHERE n.nspname = $1
			  AND c.relname = $2
			  AND c.relkind IN ('r', 'p')
		`, schema, table).Scan(&oid, &resolvedSchema, &resolvedTable)
	} else {
		err = tx.QueryRow(ctx, `
			SELECT c.oid, n.nspname, c.relname
			FROM pg_catalog.pg_class c
			JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
			WHERE c.relname = $1
			  AND pg_catalog.pg_table_is_visible(c.oid)
			  AND c.relkind IN ('r', 'p')
		`, table).Scan(&oid, &resolvedSchema, &resolvedTable)
	}
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return pgTableMeta{}, fmt.Errorf("postgres adapter: target table %s not found", formatTableName(schema, table))
		}
		return pgTableMeta{}, fmt.Errorf("postgres adapter: lookup target table %s: %w", formatTableName(schema, table), err)
	}

	pkRows, err := tx.Query(ctx, `
		SELECT a.attname
		FROM pg_catalog.pg_index i
		JOIN LATERAL unnest(i.indkey) WITH ORDINALITY AS k(attnum, ord) ON true
		JOIN pg_catalog.pg_attribute a
		  ON a.attrelid = i.indrelid
		 AND a.attnum = k.attnum
		WHERE i.indrelid = $1
		  AND i.indisprimary
		  AND k.ord <= i.indnkeyatts
		  AND a.attnum > 0
		  AND NOT a.attisdropped
		ORDER BY k.ord
	`, oid)
	if err != nil {
		return pgTableMeta{}, fmt.Errorf("postgres adapter: query primary keys for %s: %w", formatTableName(resolvedSchema, resolvedTable), err)
	}
	defer pkRows.Close()

	var pks []string
	for pkRows.Next() {
		var col string
		if err := pkRows.Scan(&col); err != nil {
			return pgTableMeta{}, fmt.Errorf("postgres adapter: scan primary key column: %w", err)
		}
		pks = append(pks, col)
	}
	if err := pkRows.Err(); err != nil {
		return pgTableMeta{}, fmt.Errorf("postgres adapter: iterate primary keys: %w", err)
	}
	if len(pks) == 0 {
		return pgTableMeta{}, fmt.Errorf("postgres adapter: table %s has no primary key", formatTableName(resolvedSchema, resolvedTable))
	}

	colRows, err := tx.Query(ctx, `
		SELECT a.attname, a.attgenerated::text, a.attidentity::text
		FROM pg_catalog.pg_attribute a
		WHERE a.attrelid = $1
		  AND a.attnum > 0
		  AND NOT a.attisdropped
		ORDER BY a.attnum
	`, oid)
	if err != nil {
		return pgTableMeta{}, fmt.Errorf("postgres adapter: query columns for %s: %w", formatTableName(resolvedSchema, resolvedTable), err)
	}
	defer colRows.Close()

	var (
		allCols           []string
		writableCols      []string
		hasAlwaysIdentity bool
	)
	for colRows.Next() {
		var (
			name      string
			generated string
			identity  string
		)
		if err := colRows.Scan(&name, &generated, &identity); err != nil {
			return pgTableMeta{}, fmt.Errorf("postgres adapter: scan table column: %w", err)
		}
		allCols = append(allCols, name)
		if generated == "" {
			writableCols = append(writableCols, name)
			if identity == "a" {
				hasAlwaysIdentity = true
			}
		}
	}
	if err := colRows.Err(); err != nil {
		return pgTableMeta{}, fmt.Errorf("postgres adapter: iterate table columns: %w", err)
	}

	return pgTableMeta{
		oid:               oid,
		schema:            resolvedSchema,
		table:             resolvedTable,
		primaryKeys:       pks,
		allColumns:        allCols,
		writableColumns:   writableCols,
		hasAlwaysIdentity: hasAlwaysIdentity,
	}, nil
}

func selectRowsByWhere(ctx context.Context, tx pgx.Tx, schema, table string, only bool, alias, whereSQL string) ([]map[string]*string, error) {
	var b strings.Builder
	b.WriteString("SELECT * FROM ")
	if only {
		b.WriteString("ONLY ")
	}
	b.WriteString(sanitizeTableIdentifier(schema, table))
	if alias != "" {
		b.WriteString(" AS ")
		b.WriteString(pgx.Identifier{alias}.Sanitize())
	}
	if strings.TrimSpace(whereSQL) != "" {
		b.WriteString(" WHERE (")
		b.WriteString(whereSQL)
		b.WriteByte(')')
	}
	b.WriteString(" LIMIT ")
	b.WriteString(strconv.Itoa(maxSnapshotRows + 1))

	return queryTextRows(ctx, tx, b.String())
}

func selectRowsByPKs(ctx context.Context, tx pgx.Tx, schema, table string, primaryKeys []string, pkTuples []map[string]string) ([]map[string]*string, error) {
	if len(pkTuples) == 0 {
		return []map[string]*string{}, nil
	}

	var b strings.Builder
	b.WriteString("SELECT * FROM ")
	b.WriteString(sanitizeTableIdentifier(schema, table))
	b.WriteString(" WHERE ")

	params := make([]any, 0, len(pkTuples)*len(primaryKeys))
	paramIdx := 1

	for i, tuple := range pkTuples {
		if i > 0 {
			b.WriteString(" OR ")
		}
		b.WriteByte('(')
		for j, pk := range primaryKeys {
			if j > 0 {
				b.WriteString(" AND ")
			}
			val, ok := tuple[pk]
			if !ok {
				return nil, fmt.Errorf("postgres adapter: missing primary key %q in lookup tuple", pk)
			}
			b.WriteString(pgx.Identifier{pk}.Sanitize())
			b.WriteString(" = $")
			b.WriteString(strconv.Itoa(paramIdx))
			params = append(params, val)
			paramIdx++
		}
		b.WriteByte(')')
	}

	b.WriteString(" LIMIT ")
	b.WriteString(strconv.Itoa(maxSnapshotRows + 1))

	return queryTextRows(ctx, tx, b.String(), params...)
}

func queryTextRows(ctx context.Context, tx pgx.Tx, query string, params ...any) ([]map[string]*string, error) {
	queryArgs := make([]any, 0, len(params)+2)
	queryArgs = append(queryArgs, pgx.QueryExecModeDescribeExec, pgx.QueryResultFormats{pgx.TextFormatCode})
	queryArgs = append(queryArgs, params...)

	rows, err := tx.Query(ctx, query, queryArgs...)
	if err != nil {
		return nil, fmt.Errorf("postgres adapter: snapshot query failed: %w", err)
	}
	defer rows.Close()

	fields := rows.FieldDescriptions()
	result := make([]map[string]*string, 0)

	for rows.Next() {
		if len(result) >= maxSnapshotRows {
			return nil, fmt.Errorf("postgres adapter: statement affects more than %d rows; refusing to snapshot", maxSnapshotRows)
		}

		rawVals := rows.RawValues()
		rowMap := make(map[string]*string, len(fields))
		for i, fd := range fields {
			if i >= len(rawVals) || rawVals[i] == nil {
				rowMap[fd.Name] = nil
				continue
			}
			rowMap[fd.Name] = new(string(rawVals[i]))
		}
		result = append(result, rowMap)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("postgres adapter: read snapshot rows: %w", err)
	}

	return result, nil
}

func buildInverseSQL(action, tableIdent string, primaryKeys, columns []string, overridingSystemValue bool, row map[string]*string) (string, []any, error) {
	switch action {
	case pgActionDeleteRows:
		var b strings.Builder
		b.WriteString("DELETE FROM ")
		b.WriteString(tableIdent)
		b.WriteString(" WHERE ")

		params := make([]any, 0, len(primaryKeys))
		for i, pk := range primaryKeys {
			if i > 0 {
				b.WriteString(" AND ")
			}
			val, exists := row[pk]
			if !exists || val == nil {
				return "", nil, fmt.Errorf("missing non-null primary key %q", pk)
			}
			b.WriteString(pgx.Identifier{pk}.Sanitize())
			b.WriteString(" = $")
			b.WriteString(strconv.Itoa(i + 1))
			params = append(params, *val)
		}
		return b.String(), params, nil

	case pgActionUpdateRows:
		nonPKCols := nonPrimaryKeyColumns(columns, primaryKeys, row)
		if len(nonPKCols) == 0 {
			return "", nil, errors.New("no non-primary-key columns available to restore")
		}

		var b strings.Builder
		b.WriteString("UPDATE ")
		b.WriteString(tableIdent)
		b.WriteString(" SET ")

		params := make([]any, 0, len(nonPKCols)+len(primaryKeys))
		paramIdx := 1
		for i, col := range nonPKCols {
			if i > 0 {
				b.WriteString(", ")
			}
			b.WriteString(pgx.Identifier{col}.Sanitize())
			b.WriteString(" = $")
			b.WriteString(strconv.Itoa(paramIdx))
			params = append(params, nullableParam(row[col]))
			paramIdx++
		}

		b.WriteString(" WHERE ")
		for i, pk := range primaryKeys {
			if i > 0 {
				b.WriteString(" AND ")
			}
			val, exists := row[pk]
			if !exists || val == nil {
				return "", nil, fmt.Errorf("missing non-null primary key %q", pk)
			}
			b.WriteString(pgx.Identifier{pk}.Sanitize())
			b.WriteString(" = $")
			b.WriteString(strconv.Itoa(paramIdx))
			params = append(params, *val)
			paramIdx++
		}
		return b.String(), params, nil

	case pgActionInsertRows:
		insertCols := orderedRowColumns(columns, row)
		if len(insertCols) == 0 {
			return "", nil, errors.New("no columns available to insert")
		}

		var b strings.Builder
		b.WriteString("INSERT INTO ")
		b.WriteString(tableIdent)
		b.WriteString(" (")

		params := make([]any, 0, len(insertCols))
		for i, col := range insertCols {
			if i > 0 {
				b.WriteString(", ")
			}
			b.WriteString(pgx.Identifier{col}.Sanitize())
			params = append(params, nullableParam(row[col]))
		}
		if overridingSystemValue {
			b.WriteString(") OVERRIDING SYSTEM VALUE VALUES (")
		} else {
			b.WriteString(") VALUES (")
		}
		for i := range insertCols {
			if i > 0 {
				b.WriteString(", ")
			}
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(i + 1))
		}
		b.WriteString(") ON CONFLICT (")
		for i, pk := range primaryKeys {
			if i > 0 {
				b.WriteString(", ")
			}
			b.WriteString(pgx.Identifier{pk}.Sanitize())
		}
		b.WriteString(") DO NOTHING")
		return b.String(), params, nil

	default:
		return "", nil, fmt.Errorf("unsupported rollback action %q", action)
	}
}

func nullableParam(val *string) any {
	if val == nil {
		return nil
	}
	return *val
}

func nonPrimaryKeyColumns(columns, primaryKeys []string, row map[string]*string) []string {
	pkSet := make(map[string]struct{}, len(primaryKeys))
	for _, pk := range primaryKeys {
		pkSet[pk] = struct{}{}
	}

	ordered := orderedRowColumns(columns, row)
	out := make([]string, 0, len(ordered))
	for _, col := range ordered {
		if _, isPK := pkSet[col]; isPK {
			continue
		}
		out = append(out, col)
	}
	return out
}

func orderedRowColumns(columns []string, row map[string]*string) []string {
	if len(columns) > 0 {
		out := make([]string, 0, len(columns))
		for _, col := range columns {
			if _, exists := row[col]; exists {
				out = append(out, col)
			}
		}
		return out
	}

	keys := make([]string, 0, len(row))
	for k := range row {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func extractInsertedPKRows(before pgSnapshot, afterState json.RawMessage, existingPKs map[string]struct{}) []map[string]*string {
	var candidates []map[string]*string
	authoritativeAfter := false

	if len(afterState) > 0 {
		var after pgSnapshot
		if err := json.Unmarshal(afterState, &after); err == nil && after.Operation == pgOpInsert {
			authoritativeAfter = true
			for _, row := range after.Rows {
				pkRow, ok := projectPKRow(row, before.PrimaryKeys)
				if !ok {
					continue
				}
				candidates = append(candidates, pkRow)
			}
		} else if len(before.ReturningCols) > 0 {
			tuples := extractPKsFromToolResult(afterState, before.PrimaryKeys, before.ReturningCols)
			for _, tuple := range tuples {
				candidates = append(candidates, stringMapToPtrMap(tuple))
			}
		}
	}

	if !authoritativeAfter && len(candidates) == 0 && len(before.ExplicitPKs) > 0 {
		for _, tuple := range before.ExplicitPKs {
			candidates = append(candidates, stringMapToPtrMap(tuple))
		}
	}

	seen := make(map[string]struct{}, len(candidates))
	out := make([]map[string]*string, 0, len(candidates))
	for _, row := range candidates {
		sig, ok := rowPKSignature(row, before.PrimaryKeys)
		if !ok {
			continue
		}
		if _, existed := existingPKs[sig]; existed {
			continue
		}
		if _, dup := seen[sig]; dup {
			continue
		}
		seen[sig] = struct{}{}
		out = append(out, row)
	}
	return out
}

func projectPKRow(row map[string]*string, primaryKeys []string) (map[string]*string, bool) {
	out := make(map[string]*string, len(primaryKeys))
	for _, pk := range primaryKeys {
		val, exists := row[pk]
		if !exists || val == nil {
			return nil, false
		}
		out[pk] = new(*val)
	}
	return out, true
}

func stringMapToPtrMap(in map[string]string) map[string]*string {
	out := make(map[string]*string, len(in))
	for k, v := range in {
		out[k] = new(v)
	}
	return out
}

func rowPKSignature(row map[string]*string, primaryKeys []string) (string, bool) {
	parts := make([]string, len(primaryKeys))
	for i, pk := range primaryKeys {
		val, exists := row[pk]
		if !exists || val == nil {
			return "", false
		}
		parts[i] = *val
	}
	raw, err := json.Marshal(parts)
	if err != nil {
		return "", false
	}
	return string(raw), true
}

func pkTupleSignature(tuple map[string]string, primaryKeys []string) (string, bool) {
	parts := make([]string, len(primaryKeys))
	for i, pk := range primaryKeys {
		val, exists := tuple[pk]
		if !exists {
			return "", false
		}
		parts[i] = val
	}
	raw, err := json.Marshal(parts)
	if err != nil {
		return "", false
	}
	return string(raw), true
}

func dedupePKTuples(tuples []map[string]string, primaryKeys []string) []map[string]string {
	seen := make(map[string]struct{}, len(tuples))
	out := make([]map[string]string, 0, len(tuples))
	for _, t := range tuples {
		sig, ok := pkTupleSignature(t, primaryKeys)
		if !ok {
			continue
		}
		if _, dup := seen[sig]; dup {
			continue
		}
		seen[sig] = struct{}{}
		out = append(out, t)
	}
	return out
}

func sanitizeTableIdentifier(schema, table string) string {
	if schema == "" {
		return pgx.Identifier{table}.Sanitize()
	}
	return pgx.Identifier{schema, table}.Sanitize()
}

func formatTableName(schema, table string) string {
	if schema == "" {
		return table
	}
	return schema + "." + table
}

func marshalPGSnapshot(snap pgSnapshot) (json.RawMessage, error) {
	raw, err := json.Marshal(snap)
	if err != nil {
		return nil, fmt.Errorf("postgres adapter: encode snapshot: %w", err)
	}
	return raw, nil
}

func marshalPGPlan(plan pgInversePlan) (json.RawMessage, error) {
	raw, err := json.Marshal(plan)
	if err != nil {
		return nil, fmt.Errorf("postgres adapter: encode inverse plan: %w", err)
	}
	return raw, nil
}

func extractPKsFromToolResult(toolResult json.RawMessage, primaryKeys []string, returningCols map[string]string) []map[string]string {
	trimmed := bytes.TrimSpace(toolResult)
	if len(trimmed) == 0 {
		return nil
	}

	val, err := decodeJSONValue(trimmed)
	if err != nil {
		return nil
	}

	rows := extractResultRowObjectsFromValue(val)
	if out := extractPKsFromRows(rows, primaryKeys, returningCols); len(out) > 0 {
		return out
	}

	// Fallback: if a single row-like object did not contain primary keys directly,
	// check whether it wraps the actual row under "data" or "result".
	if len(rows) == 1 {
		for _, key := range []string{"data", "result"} {
			if inner, ok := rows[0][key].(map[string]any); ok {
				if out := extractPKsFromRows(rowsFromDecodedJSON(inner), primaryKeys, returningCols); len(out) > 0 {
					return out
				}
			}
		}
	}

	return nil
}

func extractPKsFromRows(rows []map[string]any, primaryKeys []string, returningCols map[string]string) []map[string]string {
	if len(rows) == 0 {
		return nil
	}

	out := make([]map[string]string, 0, len(rows))
	for _, row := range rows {
		tuple := make(map[string]string, len(primaryKeys))
		complete := true
		for _, pk := range primaryKeys {
			key := pk
			if alias, ok := returningCols[pk]; ok && alias != "" {
				key = alias
			}
			rawVal, exists := row[key]
			if !exists && key != pk {
				rawVal, exists = row[pk]
			}
			if !exists {
				complete = false
				break
			}
			strVal, err := scalarToString(rawVal)
			if err != nil {
				complete = false
				break
			}
			tuple[pk] = strVal
		}
		if complete {
			out = append(out, tuple)
		}
	}
	return out
}

func extractResultRowObjectsFromValue(val any) []map[string]any {
	if obj, ok := val.(map[string]any); ok {
		if structured, exists := obj["structuredContent"]; exists {
			switch structured.(type) {
			case map[string]any, []any:
				if rows := rowsFromDecodedJSON(structured); len(rows) > 0 {
					return rows
				}
			}
		}

		if content, ok := obj["content"].([]any); ok {
			var out []map[string]any
			for _, item := range content {
				part, ok := item.(map[string]any)
				if !ok {
					continue
				}
				text, ok := part["text"].(string)
				if !ok || strings.TrimSpace(text) == "" {
					continue
				}
				embedded, err := decodeJSONValue([]byte(text))
				if err != nil {
					continue
				}
				out = append(out, rowsFromDecodedJSON(embedded)...)
			}
			if len(out) > 0 {
				return out
			}
		}
	}

	return rowsFromDecodedJSON(val)
}

func rowsFromDecodedJSON(val any) []map[string]any {
	switch node := val.(type) {
	case []any:
		out := make([]map[string]any, 0, len(node))
		for _, item := range node {
			if m, ok := item.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out

	case map[string]any:
		if colsRaw, hasCols := node["columns"].([]any); hasCols {
			if rowsRaw, hasRows := node["rows"].([]any); hasRows {
				if tabular := rowsFromTabular(colsRaw, rowsRaw); len(tabular) > 0 {
					return tabular
				}
			}
		}

		for _, wrapperKey := range []string{"rows", "records", "data", "result"} {
			inner, exists := node[wrapperKey]
			if !exists {
				continue
			}

			switch innerTyped := inner.(type) {
			case []any:
				if rows := rowsFromDecodedJSON(innerTyped); len(rows) > 0 {
					return rows
				}
			case map[string]any:
				if len(node) == 1 || hasRowWrapper(innerTyped) {
					if rows := rowsFromDecodedJSON(innerTyped); len(rows) > 0 {
						return rows
					}
				}
			}
		}

		return []map[string]any{node}

	default:
		return nil
	}
}

func hasRowWrapper(obj map[string]any) bool {
	if _, hasCols := obj["columns"].([]any); hasCols {
		if _, hasRows := obj["rows"].([]any); hasRows {
			return true
		}
	}
	for _, key := range []string{"rows", "records"} {
		if _, ok := obj[key].([]any); ok {
			return true
		}
	}
	return false
}

func rowsFromTabular(colsRaw, rowsRaw []any) []map[string]any {
	cols := make([]string, len(colsRaw))
	for i, c := range colsRaw {
		s, ok := c.(string)
		if !ok || s == "" {
			return nil
		}
		cols[i] = s
	}

	out := make([]map[string]any, 0, len(rowsRaw))
	for _, r := range rowsRaw {
		arr, ok := r.([]any)
		if !ok || len(arr) != len(cols) {
			continue
		}
		m := make(map[string]any, len(cols))
		for i, col := range cols {
			m[col] = arr[i]
		}
		out = append(out, m)
	}
	return out
}

// --- SQL Lexer and DML Parser ---

type sqlTokenKind int

const (
	sqlTokIdent sqlTokenKind = iota
	sqlTokQuotedIdent
	sqlTokString
	sqlTokNumber
	sqlTokParam
	sqlTokSymbol
)

type sqlToken struct {
	kind  sqlTokenKind
	raw   string
	value string
	upper string
	start int
	end   int
}

func (t sqlToken) isKeyword(kw string) bool {
	return t.kind == sqlTokIdent && t.upper == kw
}

func (t sqlToken) isSymbol(sym string) bool {
	return t.kind == sqlTokSymbol && t.raw == sym
}

func (t sqlToken) isIdentLike() bool {
	return t.kind == sqlTokIdent || t.kind == sqlTokQuotedIdent
}

type sqlLiteral struct {
	known  bool
	isNull bool
	value  string
}

type parsedWriteSQL struct {
	op            string
	schema        string
	table         string
	only          bool
	alias         string
	whereSQL      string
	columns       []string
	setColumns    []string
	valueTuples   [][]sqlLiteral
	returningAll  bool
	returningCols map[string]string
}

func lexSQL(s string) ([]sqlToken, error) {
	var tokens []sqlToken
	i := 0
	for i < len(s) {
		switch {
		case isSQLSpace(s[i]):
			i++

		case i+1 < len(s) && s[i] == '-' && s[i+1] == '-':
			i += 2
			for i < len(s) && s[i] != '\n' {
				i++
			}

		case i+1 < len(s) && s[i] == '/' && s[i+1] == '*':
			next, ok := scanBlockComment(s, i)
			if !ok {
				return nil, errors.New("postgres adapter: unterminated SQL block comment")
			}
			i = next

		case isPGSQLescapeStringStart(s, i):
			val, next, ok := scanEscapeString(s, i+1)
			if !ok {
				return nil, errors.New("postgres adapter: unterminated SQL escape string literal")
			}
			tokens = append(tokens, sqlToken{
				kind:  sqlTokString,
				raw:   s[i:next],
				value: val,
				start: i,
				end:   next,
			})
			i = next

		case s[i] == '\'':
			val, next, ok := scanQuotedLiteral(s, i, '\'')
			if !ok {
				return nil, errors.New("postgres adapter: unterminated SQL string literal")
			}
			tokens = append(tokens, sqlToken{
				kind:  sqlTokString,
				raw:   s[i:next],
				value: val,
				start: i,
				end:   next,
			})
			i = next

		case s[i] == '"':
			val, next, ok := scanQuotedLiteral(s, i, '"')
			if !ok {
				return nil, errors.New("postgres adapter: unterminated SQL quoted identifier")
			}
			if val == "" {
				return nil, errors.New("postgres adapter: empty SQL quoted identifier")
			}
			tokens = append(tokens, sqlToken{
				kind:  sqlTokQuotedIdent,
				raw:   s[i:next],
				value: val,
				start: i,
				end:   next,
			})
			i = next

		case s[i] == '$':
			if tag, ok := parseSQLDollarTag(s[i:]); ok {
				bodyStart := i + len(tag)
				endIdx := strings.Index(s[bodyStart:], tag)
				if endIdx < 0 {
					return nil, errors.New("postgres adapter: unterminated SQL dollar-quoted string")
				}
				next := bodyStart + endIdx + len(tag)
				tokens = append(tokens, sqlToken{
					kind:  sqlTokString,
					raw:   s[i:next],
					value: s[bodyStart : bodyStart+endIdx],
					start: i,
					end:   next,
				})
				i = next
				continue
			}
			if i+1 < len(s) && isASCIIDigit(s[i+1]) {
				j := i + 1
				for j < len(s) && isASCIIDigit(s[j]) {
					j++
				}
				tokens = append(tokens, sqlToken{
					kind:  sqlTokParam,
					raw:   s[i:j],
					value: s[i:j],
					start: i,
					end:   j,
				})
				i = j
				continue
			}
			tokens = append(tokens, sqlToken{
				kind:  sqlTokSymbol,
				raw:   "$",
				value: "$",
				start: i,
				end:   i + 1,
			})
			i++

		case isASCIIDigit(s[i]):
			j := i + 1
			for j < len(s) && isASCIIDigit(s[j]) {
				j++
			}
			if j < len(s) && s[j] == '.' && (j+1 >= len(s) || s[j+1] != '.') {
				j++
				for j < len(s) && isASCIIDigit(s[j]) {
					j++
				}
			}
			if j < len(s) && (s[j] == 'e' || s[j] == 'E') {
				k := j + 1
				if k < len(s) && (s[k] == '+' || s[k] == '-') {
					k++
				}
				if k < len(s) && isASCIIDigit(s[k]) {
					j = k + 1
					for j < len(s) && isASCIIDigit(s[j]) {
						j++
					}
				}
			}
			tokens = append(tokens, sqlToken{
				kind:  sqlTokNumber,
				raw:   s[i:j],
				value: s[i:j],
				start: i,
				end:   j,
			})
			i = j

		case isSQLIdentStart(s[i]):
			j := i + 1
			for j < len(s) && isSQLIdentContinue(s[j]) {
				j++
			}
			raw := s[i:j]
			tokens = append(tokens, sqlToken{
				kind:  sqlTokIdent,
				raw:   raw,
				value: strings.ToLower(raw),
				upper: strings.ToUpper(raw),
				start: i,
				end:   j,
			})
			i = j

		case i+1 < len(s) && s[i] == ':' && s[i+1] == ':':
			tokens = append(tokens, sqlToken{
				kind:  sqlTokSymbol,
				raw:   "::",
				value: "::",
				start: i,
				end:   i + 2,
			})
			i += 2

		default:
			tokens = append(tokens, sqlToken{
				kind:  sqlTokSymbol,
				raw:   s[i : i+1],
				value: s[i : i+1],
				start: i,
				end:   i + 1,
			})
			i++
		}
	}

	return tokens, nil
}

func parseWriteSQL(sqlText string) (parsedWriteSQL, error) {
	tokens, err := lexSQL(sqlText)
	if err != nil {
		return parsedWriteSQL{}, err
	}
	if len(tokens) == 0 {
		return parsedWriteSQL{}, errors.New("postgres adapter: empty SQL statement")
	}

	// Reject multi-statement SQL (any semicolon with subsequent tokens).
	for idx, tok := range tokens {
		if tok.isSymbol(";") {
			if idx != len(tokens)-1 {
				return parsedWriteSQL{}, errors.New("postgres adapter: multi-statement SQL is not allowed")
			}
			tokens = tokens[:idx]
			break
		}
	}
	if len(tokens) == 0 {
		return parsedWriteSQL{}, errors.New("postgres adapter: empty SQL statement")
	}

	if tokens[0].kind != sqlTokIdent {
		return parsedWriteSQL{}, fmt.Errorf("postgres adapter: unexpected leading SQL token %q", tokens[0].raw)
	}

	switch tokens[0].upper {
	case "WITH":
		return parsedWriteSQL{}, errors.New("postgres adapter: WITH CTE statements are not supported for snapshotting")
	case "DROP", "TRUNCATE", "ALTER", "CREATE", "GRANT", "REVOKE", "MERGE":
		return parsedWriteSQL{}, fmt.Errorf("postgres adapter: DDL/DCL SQL statement %s is not supported", tokens[0].upper)
	case pgOpInsert:
		return parseInsertSQL(tokens)
	case pgOpUpdate:
		return parseUpdateSQL(sqlText, tokens)
	case pgOpDelete:
		return parseDeleteSQL(sqlText, tokens)
	default:
		return parsedWriteSQL{}, fmt.Errorf("postgres adapter: unsupported SQL statement %q", tokens[0].upper)
	}
}

func parseInsertSQL(tokens []sqlToken) (parsedWriteSQL, error) {
	if len(tokens) < 4 || !tokens[1].isKeyword("INTO") {
		return parsedWriteSQL{}, errors.New("postgres adapter: invalid INSERT syntax; expected INSERT INTO <table>")
	}

	schema, table, idx, err := parseTableRef(tokens, 2)
	if err != nil {
		return parsedWriteSQL{}, err
	}

	parsed := parsedWriteSQL{
		op:     pgOpInsert,
		schema: schema,
		table:  table,
	}

	// Optional table alias: INSERT INTO tbl AS a ...
	if idx < len(tokens) && tokens[idx].isKeyword("AS") {
		if idx+1 >= len(tokens) || !tokens[idx+1].isIdentLike() {
			return parsedWriteSQL{}, errors.New("postgres adapter: invalid INSERT table alias")
		}
		parsed.alias = tokens[idx+1].value
		idx += 2
	}

	// Optional column list: (col1, col2, ...)
	if idx < len(tokens) && tokens[idx].isSymbol("(") {
		cols, nextIdx, err := parseColumnList(tokens, idx)
		if err != nil {
			return parsedWriteSQL{}, err
		}
		parsed.columns = cols
		idx = nextIdx
	}

	if idx >= len(tokens) {
		return parsedWriteSQL{}, errors.New("postgres adapter: incomplete INSERT statement")
	}

	switch {
	case tokens[idx].isKeyword("VALUES"):
		tuples, nextIdx, err := parseValuesClauses(tokens, idx+1)
		if err != nil {
			return parsedWriteSQL{}, err
		}
		if len(parsed.columns) > 0 {
			for tIdx, tuple := range tuples {
				if len(tuple) != len(parsed.columns) {
					return parsedWriteSQL{}, fmt.Errorf(
						"postgres adapter: INSERT VALUES tuple %d has %d expressions, expected %d",
						tIdx+1, len(tuple), len(parsed.columns),
					)
				}
			}
		}
		parsed.valueTuples = tuples
		idx = nextIdx

	case tokens[idx].isKeyword("DEFAULT"):
		if idx+1 >= len(tokens) || !tokens[idx+1].isKeyword("VALUES") {
			return parsedWriteSQL{}, errors.New("postgres adapter: invalid INSERT DEFAULT clause")
		}
		idx += 2

	case tokens[idx].isKeyword("SELECT"), tokens[idx].isKeyword("TABLE"), tokens[idx].isKeyword("WITH"):
		return parsedWriteSQL{}, errors.New("postgres adapter: INSERT ... SELECT is not supported for snapshotting")

	default:
		return parsedWriteSQL{}, fmt.Errorf("postgres adapter: unsupported INSERT clause starting with %q", tokens[idx].raw)
	}

	// Optional ON CONFLICT clause: allow DO NOTHING, reject DO UPDATE (upsert mutates existing rows).
	if idx < len(tokens) && tokens[idx].isKeyword("ON") {
		if idx+1 >= len(tokens) || !tokens[idx+1].isKeyword("CONFLICT") {
			return parsedWriteSQL{}, errors.New("postgres adapter: invalid ON clause in INSERT")
		}
		nextIdx, err := skipOnConflictClause(tokens, idx+2)
		if err != nil {
			return parsedWriteSQL{}, err
		}
		idx = nextIdx
	}

	// Optional RETURNING clause.
	if idx < len(tokens) {
		if !tokens[idx].isKeyword("RETURNING") {
			return parsedWriteSQL{}, fmt.Errorf("postgres adapter: unexpected trailing token %q in INSERT", tokens[idx].raw)
		}
		retAll, retCols, err := parseReturningClause(tokens[idx+1:])
		if err != nil {
			return parsedWriteSQL{}, err
		}
		parsed.returningAll = retAll
		parsed.returningCols = retCols
	}

	return parsed, nil
}

func parseUpdateSQL(sqlText string, tokens []sqlToken) (parsedWriteSQL, error) {
	idx := 1
	only := false
	if idx < len(tokens) && tokens[idx].isKeyword("ONLY") {
		only = true
		idx++
	}

	schema, table, idx, err := parseTableRef(tokens, idx)
	if err != nil {
		return parsedWriteSQL{}, err
	}

	// Optional table alias before SET.
	var alias string
	if idx < len(tokens) && tokens[idx].isKeyword("AS") {
		if idx+1 >= len(tokens) || !tokens[idx+1].isIdentLike() {
			return parsedWriteSQL{}, errors.New("postgres adapter: invalid UPDATE table alias")
		}
		alias = tokens[idx+1].value
		idx += 2
	} else if idx < len(tokens) && tokens[idx].isIdentLike() && !tokens[idx].isKeyword("SET") {
		alias = tokens[idx].value
		idx++
	}

	if idx >= len(tokens) || !tokens[idx].isKeyword("SET") {
		return parsedWriteSQL{}, errors.New("postgres adapter: invalid UPDATE syntax; expected SET")
	}
	idx++
	setStart := idx

	depth := 0
	whereIdx := -1
	retIdx := -1
	for i := idx; i < len(tokens); i++ {
		tok := tokens[i]
		switch {
		case tok.isSymbol("("):
			depth++
		case tok.isSymbol(")"):
			depth--
			if depth < 0 {
				return parsedWriteSQL{}, errors.New("postgres adapter: unbalanced ')' in UPDATE")
			}
		case depth == 0 && tok.isKeyword("FROM") && whereIdx < 0 && (i == 0 || !tokens[i-1].isKeyword("DISTINCT")):
			return parsedWriteSQL{}, errors.New("postgres adapter: UPDATE ... FROM is not supported for snapshotting")
		case depth == 0 && tok.isKeyword("WHERE"):
			if whereIdx < 0 && retIdx < 0 {
				whereIdx = i
			}
		case depth == 0 && tok.isKeyword("RETURNING"):
			if retIdx < 0 {
				retIdx = i
			}
		}
	}
	if depth != 0 {
		return parsedWriteSQL{}, errors.New("postgres adapter: unbalanced '(' in UPDATE")
	}

	setEnd := len(tokens)
	if whereIdx >= 0 {
		setEnd = whereIdx
	} else if retIdx >= 0 {
		setEnd = retIdx
	}
	if setEnd <= setStart {
		return parsedWriteSQL{}, errors.New("postgres adapter: UPDATE SET clause is empty")
	}

	setColumns, err := parseUpdateSetColumns(tokens[setStart:setEnd])
	if err != nil {
		return parsedWriteSQL{}, err
	}

	parsed := parsedWriteSQL{
		op:         pgOpUpdate,
		schema:     schema,
		table:      table,
		only:       only,
		alias:      alias,
		setColumns: setColumns,
	}

	if whereIdx >= 0 {
		whereEnd := len(tokens)
		if retIdx >= 0 {
			whereEnd = retIdx
		}
		whereSQL, err := extractWhereSlice(sqlText, tokens[whereIdx+1:whereEnd])
		if err != nil {
			return parsedWriteSQL{}, err
		}
		parsed.whereSQL = whereSQL
	}

	if retIdx >= 0 {
		retAll, retCols, err := parseReturningClause(tokens[retIdx+1:])
		if err != nil {
			return parsedWriteSQL{}, err
		}
		parsed.returningAll = retAll
		parsed.returningCols = retCols
	}

	return parsed, nil
}

func parseDeleteSQL(sqlText string, tokens []sqlToken) (parsedWriteSQL, error) {
	if len(tokens) < 3 || !tokens[1].isKeyword("FROM") {
		return parsedWriteSQL{}, errors.New("postgres adapter: invalid DELETE syntax; expected DELETE FROM <table>")
	}

	idx := 2
	only := false
	if idx < len(tokens) && tokens[idx].isKeyword("ONLY") {
		only = true
		idx++
	}

	schema, table, idx, err := parseTableRef(tokens, idx)
	if err != nil {
		return parsedWriteSQL{}, err
	}

	var alias string
	if idx < len(tokens) && tokens[idx].isKeyword("AS") {
		if idx+1 >= len(tokens) || !tokens[idx+1].isIdentLike() {
			return parsedWriteSQL{}, errors.New("postgres adapter: invalid DELETE table alias")
		}
		alias = tokens[idx+1].value
		idx += 2
	} else if idx < len(tokens) && tokens[idx].isIdentLike() &&
		!tokens[idx].isKeyword("USING") &&
		!tokens[idx].isKeyword("WHERE") &&
		!tokens[idx].isKeyword("RETURNING") {
		alias = tokens[idx].value
		idx++
	}

	depth := 0
	whereIdx := -1
	retIdx := -1
	for i := idx; i < len(tokens); i++ {
		tok := tokens[i]
		switch {
		case tok.isSymbol("("):
			depth++
		case tok.isSymbol(")"):
			depth--
			if depth < 0 {
				return parsedWriteSQL{}, errors.New("postgres adapter: unbalanced ')' in DELETE")
			}
		case depth == 0 && tok.isKeyword("USING"):
			if whereIdx < 0 {
				return parsedWriteSQL{}, errors.New("postgres adapter: DELETE ... USING is not supported for snapshotting")
			}
		case depth == 0 && tok.isKeyword("WHERE"):
			if whereIdx < 0 && retIdx < 0 {
				whereIdx = i
			}
		case depth == 0 && tok.isKeyword("RETURNING"):
			if retIdx < 0 {
				retIdx = i
			}
		}
	}
	if depth != 0 {
		return parsedWriteSQL{}, errors.New("postgres adapter: unbalanced '(' in DELETE")
	}

	if idx < len(tokens) && whereIdx != idx && retIdx != idx {
		return parsedWriteSQL{}, fmt.Errorf("postgres adapter: unexpected token %q in DELETE", tokens[idx].raw)
	}

	parsed := parsedWriteSQL{
		op:     pgOpDelete,
		schema: schema,
		table:  table,
		only:   only,
		alias:  alias,
	}

	if whereIdx >= 0 {
		whereEnd := len(tokens)
		if retIdx >= 0 {
			whereEnd = retIdx
		}
		whereSQL, err := extractWhereSlice(sqlText, tokens[whereIdx+1:whereEnd])
		if err != nil {
			return parsedWriteSQL{}, err
		}
		parsed.whereSQL = whereSQL
	}

	if retIdx >= 0 {
		retAll, retCols, err := parseReturningClause(tokens[retIdx+1:])
		if err != nil {
			return parsedWriteSQL{}, err
		}
		parsed.returningAll = retAll
		parsed.returningCols = retCols
	}

	return parsed, nil
}

func parseTableRef(tokens []sqlToken, idx int) (schema, table string, nextIdx int, err error) {
	if idx >= len(tokens) || !tokens[idx].isIdentLike() {
		return "", "", 0, errors.New("postgres adapter: expected table identifier")
	}
	first := tokens[idx].value
	idx++

	if idx < len(tokens) && tokens[idx].isSymbol(".") {
		if idx+1 >= len(tokens) || !tokens[idx+1].isIdentLike() {
			return "", "", 0, errors.New("postgres adapter: expected table identifier after '.'")
		}
		return first, tokens[idx+1].value, idx + 2, nil
	}

	return "", first, idx, nil
}

func parseColumnList(tokens []sqlToken, openParenIdx int) ([]string, int, error) {
	idx := openParenIdx + 1
	var cols []string

	for idx < len(tokens) {
		if !tokens[idx].isIdentLike() {
			return nil, 0, fmt.Errorf("postgres adapter: expected column name in INSERT column list, got %q", tokens[idx].raw)
		}
		cols = append(cols, tokens[idx].value)
		idx++

		if idx >= len(tokens) {
			return nil, 0, errors.New("postgres adapter: unclosed INSERT column list")
		}
		if tokens[idx].isSymbol(",") {
			idx++
			continue
		}
		if tokens[idx].isSymbol(")") {
			if len(cols) == 0 {
				return nil, 0, errors.New("postgres adapter: empty INSERT column list")
			}
			return cols, idx + 1, nil
		}
		return nil, 0, fmt.Errorf("postgres adapter: unexpected token %q in INSERT column list", tokens[idx].raw)
	}

	return nil, 0, errors.New("postgres adapter: unclosed INSERT column list")
}

func parseValuesClauses(tokens []sqlToken, idx int) ([][]sqlLiteral, int, error) {
	var tuples [][]sqlLiteral

	for {
		if idx >= len(tokens) || !tokens[idx].isSymbol("(") {
			return nil, 0, errors.New("postgres adapter: expected '(' in INSERT VALUES clause")
		}
		tuple, nextIdx, err := parseValueTuple(tokens, idx)
		if err != nil {
			return nil, 0, err
		}
		tuples = append(tuples, tuple)
		idx = nextIdx

		if idx < len(tokens) && tokens[idx].isSymbol(",") {
			idx++
			continue
		}
		break
	}

	return tuples, idx, nil
}

func parseValueTuple(tokens []sqlToken, openParenIdx int) ([]sqlLiteral, int, error) {
	idx := openParenIdx + 1
	var (
		exprs    []sqlLiteral
		curStart = idx
		depth    = 0
	)

	for idx < len(tokens) {
		tok := tokens[idx]
		switch {
		case tok.isSymbol("("):
			depth++
		case tok.isSymbol(")"):
			if depth == 0 {
				if idx == curStart {
					return nil, 0, errors.New("postgres adapter: empty expression in INSERT VALUES tuple")
				}
				exprs = append(exprs, parseLiteralExpr(tokens[curStart:idx]))
				return exprs, idx + 1, nil
			}
			depth--
		case tok.isSymbol(",") && depth == 0:
			if idx == curStart {
				return nil, 0, errors.New("postgres adapter: empty expression in INSERT VALUES tuple")
			}
			exprs = append(exprs, parseLiteralExpr(tokens[curStart:idx]))
			curStart = idx + 1
		}
		idx++
	}

	return nil, 0, errors.New("postgres adapter: unclosed '(' in INSERT VALUES tuple")
}

// parseLiteralExpr recognizes simple scalar SQL literals (with optional
// PostgreSQL ::type cast suffixes) for INSERT primary key validation.
func parseLiteralExpr(expr []sqlToken) sqlLiteral {
	expr = trimCastSuffix(expr)
	if len(expr) == 0 {
		return sqlLiteral{}
	}

	if len(expr) == 1 {
		tok := expr[0]
		switch {
		case tok.kind == sqlTokString:
			return sqlLiteral{known: true, value: tok.value}
		case tok.kind == sqlTokNumber:
			return sqlLiteral{known: true, value: tok.value}
		case tok.isKeyword("TRUE"):
			return sqlLiteral{known: true, value: "true"}
		case tok.isKeyword("FALSE"):
			return sqlLiteral{known: true, value: "false"}
		case tok.isKeyword("NULL"):
			return sqlLiteral{known: true, isNull: true}
		default:
			return sqlLiteral{}
		}
	}

	if len(expr) == 2 && expr[1].kind == sqlTokNumber {
		if expr[0].isSymbol("-") {
			return sqlLiteral{known: true, value: "-" + expr[1].value}
		}
		if expr[0].isSymbol("+") {
			return sqlLiteral{known: true, value: expr[1].value}
		}
	}

	return sqlLiteral{}
}

func trimCastSuffix(expr []sqlToken) []sqlToken {
	depth := 0
	for i := range expr {
		switch {
		case expr[i].isSymbol("("):
			depth++
		case expr[i].isSymbol(")"):
			depth--
		case depth == 0 && expr[i].isSymbol("::"):
			if i > 0 && isSimpleTypeTokens(expr[i+1:]) {
				return expr[:i]
			}
			return nil
		}
	}
	return expr
}

func isSimpleTypeTokens(tokens []sqlToken) bool {
	if len(tokens) == 0 {
		return false
	}
	depth := 0
	for _, tok := range tokens {
		switch {
		case tok.isSymbol("("):
			depth++
		case tok.isSymbol(")"):
			depth--
			if depth < 0 {
				return false
			}
		case tok.isIdentLike(), tok.kind == sqlTokNumber, tok.isSymbol("."), tok.isSymbol(","), tok.isSymbol("["), tok.isSymbol("]"), tok.isSymbol("::"):
		default:
			return false
		}
	}
	return depth == 0
}

func skipOnConflictClause(tokens []sqlToken, idx int) (int, error) {
	depth := 0
	for i := idx; i < len(tokens); i++ {
		tok := tokens[i]
		switch {
		case tok.isSymbol("("):
			depth++
		case tok.isSymbol(")"):
			depth--
			if depth < 0 {
				return 0, errors.New("postgres adapter: unbalanced ')' in ON CONFLICT clause")
			}
		case depth == 0 && tok.isKeyword("DO"):
			if i+1 >= len(tokens) {
				return 0, errors.New("postgres adapter: incomplete ON CONFLICT DO clause")
			}
			if tokens[i+1].isKeyword("UPDATE") {
				return 0, errors.New("postgres adapter: INSERT ... ON CONFLICT DO UPDATE is not supported for snapshotting")
			}
			if !tokens[i+1].isKeyword("NOTHING") {
				return 0, fmt.Errorf("postgres adapter: unsupported ON CONFLICT DO %q clause", tokens[i+1].raw)
			}
			return i + 2, nil
		case depth == 0 && tok.isKeyword("RETURNING"):
			return 0, errors.New("postgres adapter: ON CONFLICT missing DO NOTHING")
		}
	}
	return 0, errors.New("postgres adapter: incomplete ON CONFLICT clause")
}

func parseReturningClause(tokens []sqlToken) (bool, map[string]string, error) {
	if len(tokens) == 0 {
		return false, nil, errors.New("postgres adapter: empty RETURNING clause")
	}

	items := splitTopLevelComma(tokens)
	retAll := false
	cols := make(map[string]string, len(items))

	for _, item := range items {
		if len(item) == 0 {
			return false, nil, errors.New("postgres adapter: empty item in RETURNING clause")
		}
		if len(item) == 1 && item[0].isSymbol("*") {
			retAll = true
			continue
		}
		if len(item) == 3 && item[0].isIdentLike() && item[1].isSymbol(".") && item[2].isSymbol("*") {
			retAll = true
			continue
		}

		colName, alias := extractReturningItem(item)
		if colName != "" {
			if alias == "" {
				alias = colName
			}
			cols[colName] = alias
		}
	}

	return retAll, cols, nil
}

func extractReturningItem(item []sqlToken) (colName, alias string) {
	// Patterns supported:
	//   col
	//   col AS alias
	//   col alias
	//   tbl.col
	//   tbl.col AS alias
	//   tbl.col alias
	switch len(item) {
	case 1:
		if item[0].isIdentLike() {
			return item[0].value, item[0].value
		}
	case 2:
		if item[0].isIdentLike() && item[1].isIdentLike() {
			return item[0].value, item[1].value
		}
	case 3:
		if item[0].isIdentLike() && item[1].isKeyword("AS") && item[2].isIdentLike() {
			return item[0].value, item[2].value
		}
		if item[0].isIdentLike() && item[1].isSymbol(".") && item[2].isIdentLike() {
			return item[2].value, item[2].value
		}
	case 4:
		if item[0].isIdentLike() && item[1].isSymbol(".") && item[2].isIdentLike() && item[3].isIdentLike() {
			return item[2].value, item[3].value
		}
	case 5:
		if item[0].isIdentLike() && item[1].isSymbol(".") && item[2].isIdentLike() && item[3].isKeyword("AS") && item[4].isIdentLike() {
			return item[2].value, item[4].value
		}
	}
	return "", ""
}

func splitTopLevelComma(tokens []sqlToken) [][]sqlToken {
	var (
		parts        [][]sqlToken
		start        = 0
		parenDepth   = 0
		bracketDepth = 0
	)
	for i, tok := range tokens {
		switch {
		case tok.isSymbol("("):
			parenDepth++
		case tok.isSymbol(")"):
			parenDepth--
		case tok.isSymbol("["):
			bracketDepth++
		case tok.isSymbol("]"):
			bracketDepth--
		case tok.isSymbol(",") && parenDepth == 0 && bracketDepth == 0:
			parts = append(parts, tokens[start:i])
			start = i + 1
		}
	}
	parts = append(parts, tokens[start:])
	return parts
}

func parseUpdateSetColumns(setTokens []sqlToken) ([]string, error) {
	assignments := splitTopLevelComma(setTokens)
	var cols []string

	for _, item := range assignments {
		if len(item) == 0 {
			return nil, errors.New("postgres adapter: empty assignment in UPDATE SET clause")
		}

		eqIdx := -1
		parenDepth := 0
		bracketDepth := 0
		for i, tok := range item {
			switch {
			case tok.isSymbol("("):
				parenDepth++
			case tok.isSymbol(")"):
				parenDepth--
			case tok.isSymbol("["):
				bracketDepth++
			case tok.isSymbol("]"):
				bracketDepth--
			case tok.isSymbol("=") && parenDepth == 0 && bracketDepth == 0:
				eqIdx = i
			}
			if eqIdx >= 0 {
				break
			}
		}

		if eqIdx <= 0 || eqIdx >= len(item)-1 {
			return nil, errors.New("postgres adapter: invalid UPDATE SET assignment; expected column = expression")
		}

		lhs := item[:eqIdx]
		if lhs[0].isSymbol("(") {
			if len(lhs) < 3 || !lhs[len(lhs)-1].isSymbol(")") {
				return nil, errors.New("postgres adapter: invalid multi-column target in UPDATE SET clause")
			}
			subTargets := splitTopLevelComma(lhs[1 : len(lhs)-1])
			for _, sub := range subTargets {
				col, err := parseSetTargetColumn(sub)
				if err != nil {
					return nil, err
				}
				cols = append(cols, col)
			}
			continue
		}

		col, err := parseSetTargetColumn(lhs)
		if err != nil {
			return nil, err
		}
		cols = append(cols, col)
	}

	return cols, nil
}

func parseSetTargetColumn(target []sqlToken) (string, error) {
	if len(target) == 0 || !target[0].isIdentLike() {
		return "", errors.New("postgres adapter: expected target column identifier in UPDATE SET clause")
	}

	// Validate optional PostgreSQL indirection (.field or [subscript]) after the column name.
	for i := 1; i < len(target); {
		switch {
		case target[i].isSymbol("."):
			if i+1 >= len(target) || !target[i+1].isIdentLike() {
				return "", errors.New("postgres adapter: invalid field indirection in UPDATE SET target")
			}
			i += 2
		case target[i].isSymbol("["):
			depth := 1
			i++
			for i < len(target) && depth > 0 {
				switch {
				case target[i].isSymbol("["):
					depth++
				case target[i].isSymbol("]"):
					depth--
				}
				i++
			}
			if depth != 0 {
				return "", errors.New("postgres adapter: unclosed '[' in UPDATE SET target")
			}
		default:
			return "", fmt.Errorf("postgres adapter: unexpected token %q in UPDATE SET target", target[i].raw)
		}
	}

	return target[0].value, nil
}

func validateUpdateTargets(stmt parsedWriteSQL, meta pgTableMeta) error {
	pkSet := make(map[string]struct{}, len(meta.primaryKeys))
	for _, pk := range meta.primaryKeys {
		pkSet[pk] = struct{}{}
	}

	hasWritableNonPK := false
	for _, col := range meta.writableColumns {
		if _, isPK := pkSet[col]; !isPK {
			hasWritableNonPK = true
			break
		}
	}
	if !hasWritableNonPK {
		return fmt.Errorf(
			"postgres adapter: table %s has no writable non-primary-key columns to restore on UPDATE",
			formatTableName(meta.schema, meta.table),
		)
	}

	for _, col := range stmt.setColumns {
		if _, isPK := pkSet[col]; isPK {
			return fmt.Errorf(
				"postgres adapter: UPDATE on %s modifies primary key column %q, which is not supported for snapshotting",
				formatTableName(meta.schema, meta.table), col,
			)
		}
	}

	return nil
}

func extractWhereSlice(sqlText string, whereTokens []sqlToken) (string, error) {
	if len(whereTokens) == 0 {
		return "", errors.New("postgres adapter: empty WHERE clause")
	}
	if len(whereTokens) >= 2 && whereTokens[0].isKeyword("CURRENT") && whereTokens[1].isKeyword("OF") {
		return "", errors.New("postgres adapter: WHERE CURRENT OF is not supported for snapshotting")
	}
	return strings.TrimSpace(sqlText[whereTokens[0].start:whereTokens[len(whereTokens)-1].end]), nil
}

func resolveInsertExplicitPKs(stmt parsedWriteSQL, meta pgTableMeta) ([]map[string]string, bool, error) {
	if len(stmt.valueTuples) == 0 {
		return nil, false, nil
	}

	cols := stmt.columns
	if len(cols) == 0 {
		cols = meta.allColumns
	}

	colIndex := make(map[string]int, len(cols))
	for i, c := range cols {
		colIndex[c] = i
	}

	pkPositions := make(map[string]int, len(meta.primaryKeys))
	for _, pk := range meta.primaryKeys {
		pos, exists := colIndex[pk]
		if !exists {
			return nil, false, nil
		}
		pkPositions[pk] = pos
	}

	out := make([]map[string]string, 0, len(stmt.valueTuples))
	for _, tuple := range stmt.valueTuples {
		pkMap := make(map[string]string, len(meta.primaryKeys))
		for _, pk := range meta.primaryKeys {
			pos := pkPositions[pk]
			if pos >= len(tuple) {
				return nil, false, nil
			}
			lit := tuple[pos]
			if !lit.known {
				return nil, false, nil
			}
			if lit.isNull {
				return nil, false, fmt.Errorf("postgres adapter: INSERT primary key column %q cannot be NULL", pk)
			}
			pkMap[pk] = lit.value
		}
		out = append(out, pkMap)
	}

	return out, true, nil
}

func resolveReturningPKs(stmt parsedWriteSQL, primaryKeys []string) (map[string]string, bool) {
	if stmt.returningAll {
		out := make(map[string]string, len(primaryKeys))
		for _, pk := range primaryKeys {
			out[pk] = pk
		}
		return out, true
	}

	if len(stmt.returningCols) == 0 {
		return nil, false
	}

	out := make(map[string]string, len(primaryKeys))
	for _, pk := range primaryKeys {
		alias, ok := stmt.returningCols[pk]
		if !ok {
			return nil, false
		}
		out[pk] = alias
	}
	return out, true
}

// --- Lexical helpers ---

func scanBlockComment(s string, start int) (int, bool) {
	depth := 1
	i := start + 2
	for i < len(s) && depth > 0 {
		switch {
		case i+1 < len(s) && s[i] == '/' && s[i+1] == '*':
			depth++
			i += 2
		case i+1 < len(s) && s[i] == '*' && s[i+1] == '/':
			depth--
			i += 2
		default:
			i++
		}
	}
	if depth != 0 {
		return 0, false
	}
	return i, true
}

func isPGSQLescapeStringStart(s string, i int) bool {
	if i+1 >= len(s) || (s[i] != 'E' && s[i] != 'e') || s[i+1] != '\'' {
		return false
	}
	if i > 0 && isSQLIdentContinue(s[i-1]) {
		return false
	}
	return true
}

func scanEscapeString(s string, openQuote int) (string, int, bool) {
	var b strings.Builder
	i := openQuote + 1
	for i < len(s) {
		switch s[i] {
		case '\\':
			if i+1 >= len(s) {
				return "", 0, false
			}
			next := s[i+1]
			switch {
			case next == 'n':
				b.WriteByte('\n')
				i += 2
			case next == 'r':
				b.WriteByte('\r')
				i += 2
			case next == 't':
				b.WriteByte('\t')
				i += 2
			case next == 'b':
				b.WriteByte('\b')
				i += 2
			case next == 'f':
				b.WriteByte('\f')
				i += 2
			case next == 'x':
				val, consumed, ok := parseHexDigits(s, i+2, 1, 2)
				if !ok {
					return "", 0, false
				}
				b.WriteByte(byte(val))
				i += 2 + consumed
			case next == 'u':
				val, _, ok := parseHexDigits(s, i+2, 4, 4)
				if !ok {
					return "", 0, false
				}
				r := rune(val)
				i += 6
				if utf16.IsSurrogate(r) {
					if r >= 0xD800 && r <= 0xDBFF && i+6 <= len(s) && s[i] == '\\' && s[i+1] == 'u' {
						lowVal, _, lowOK := parseHexDigits(s, i+2, 4, 4)
						if lowOK && lowVal >= 0xDC00 && lowVal <= 0xDFFF {
							r = utf16.DecodeRune(r, rune(lowVal))
							i += 6
						} else {
							return "", 0, false
						}
					} else {
						return "", 0, false
					}
				}
				b.WriteRune(r)
			case next == 'U':
				val, _, ok := parseHexDigits(s, i+2, 8, 8)
				if !ok {
					return "", 0, false
				}
				r := rune(val)
				if !utf8.ValidRune(r) {
					return "", 0, false
				}
				b.WriteRune(r)
				i += 10
			case next >= '0' && next <= '7':
				val := 0
				consumed := 0
				for j := i + 1; j < len(s) && consumed < 3 && s[j] >= '0' && s[j] <= '7'; j++ {
					val = val*8 + int(s[j]-'0')
					consumed++
				}
				if val > 0xFF {
					return "", 0, false
				}
				b.WriteByte(byte(val))
				i += 1 + consumed
			default:
				b.WriteByte(next)
				i += 2
			}
		case '\'':
			if i+1 < len(s) && s[i+1] == '\'' {
				b.WriteByte('\'')
				i += 2
				continue
			}
			return b.String(), i + 1, true
		default:
			b.WriteByte(s[i])
			i++
		}
	}
	return "", 0, false
}

func parseHexDigits(s string, start, minDigits, maxDigits int) (uint32, int, bool) {
	var (
		val      uint32
		consumed int
	)
	for j := start; j < len(s) && consumed < maxDigits; j++ {
		d, ok := hexDigitValue(s[j])
		if !ok {
			break
		}
		val = (val << 4) | d
		consumed++
	}
	if consumed < minDigits {
		return 0, 0, false
	}
	return val, consumed, true
}

func hexDigitValue(b byte) (uint32, bool) {
	switch {
	case b >= '0' && b <= '9':
		return uint32(b - '0'), true
	case b >= 'a' && b <= 'f':
		return uint32(b-'a') + 10, true
	case b >= 'A' && b <= 'F':
		return uint32(b-'A') + 10, true
	default:
		return 0, false
	}
}

func scanQuotedLiteral(s string, start int, quote byte) (string, int, bool) {
	var b strings.Builder
	i := start + 1
	for i < len(s) {
		if s[i] == quote {
			if i+1 < len(s) && s[i+1] == quote {
				b.WriteByte(quote)
				i += 2
				continue
			}
			return b.String(), i + 1, true
		}
		b.WriteByte(s[i])
		i++
	}
	return "", 0, false
}

func parseSQLDollarTag(s string) (string, bool) {
	if len(s) < 2 || s[0] != '$' {
		return "", false
	}
	if s[1] == '$' {
		return "$$", true
	}
	if !isSQLIdentStart(s[1]) {
		return "", false
	}
	for i := 2; i < len(s); i++ {
		if s[i] == '$' {
			return s[:i+1], true
		}
		if !isSQLIdentStart(s[i]) && !isASCIIDigit(s[i]) {
			return "", false
		}
	}
	return "", false
}

func isSQLSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f' || b == '\v'
}

func isASCIIDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func isSQLIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
}

func isSQLIdentContinue(b byte) bool {
	return isSQLIdentStart(b) || isASCIIDigit(b) || b == '$'
}

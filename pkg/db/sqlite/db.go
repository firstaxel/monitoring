// Package sqlite provides a pure-Go local SQLite storage backend implementing
// the policy and journal repository contracts without requiring PostgreSQL.
package sqlite

import (
	"context"
	"crypto/rand"
	"database/sql"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	null "github.com/aarondl/null/v9"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"modernc.org/sqlite"
	sqlite3lib "modernc.org/sqlite/lib"

	"github.com/firstaxel/monitoring/pkg/db/migrate"
	"github.com/firstaxel/monitoring/pkg/retry"
	"github.com/firstaxel/monitoring/pkg/service"
	"github.com/firstaxel/monitoring/pkg/state"
)

// Migrations embeds the SQL migration files for the local SQLite schema.
//
//go:embed migrations/*.sql
var Migrations embed.FS

const (
	cleanupTimeout            = 5 * time.Second
	advisoryLockLease         = 30 * time.Second
	advisoryLockRenewInterval = 10 * time.Second
	busyTimeoutMillis         = 5000
	openRetryMaxAttempts      = 8
	openRetryInitialDelay     = 25 * time.Millisecond
	openRetryMaxDelay         = 500 * time.Millisecond
	initLockMaxAttempts       = 40
	initLockInitialDelay      = 15 * time.Millisecond
	initLockMaxDelay          = 250 * time.Millisecond

	// Fixed-width UTC RFC3339Nano format ensures lexicographic ordering matches
	// chronological ordering across SQLite TEXT columns.
	timestampFormat       = "2006-01-02T15:04:05.000000000Z"
	sqliteTimestampFormat = "2006-01-02 15:04:05"

	sqlStateUniqueViolation     = "23505"
	sqlStateForeignKeyViolation = "23503"
)

const upsertAdvisoryLockSQL = `
INSERT INTO advisory_locks (lock_key, owner_id, acquired_at, expires_at)
VALUES (?, ?, ?, ?)
ON CONFLICT (lock_key) DO UPDATE
SET owner_id = EXCLUDED.owner_id,
    acquired_at = EXCLUDED.acquired_at,
    expires_at = EXCLUDED.expires_at
WHERE advisory_locks.expires_at <= ?
RETURNING owner_id
`

// dbtx abstracts *sql.DB and *sql.Tx for query execution.
type dbtx interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Store manages a single-connection WAL-mode SQLite database that backs both
// policy and journal repositories through typed views.
type Store struct {
	db          *sql.DB
	closeCtx    context.Context
	closeCancel context.CancelFunc

	lockMu sync.Mutex
	closed bool
	locks  map[int64]struct{}
	wg     sync.WaitGroup
}

// Open creates parent directories (0o700) for file-backed paths, opens a
// pure-Go SQLite database configured with WAL (for file-backed databases),
// foreign keys, busy timeout, immediate transactions, and MaxOpenConns(1),
// verifies connectivity, and applies embedded SQLite migrations.
func Open(ctx context.Context, dbPath string) (*Store, error) {
	trimmed := strings.TrimSpace(dbPath)
	if trimmed == "" {
		return nil, errors.New("sqlite: database path must not be empty")
	}

	isMemory := isMemoryDSN(trimmed)
	isPlainFile := !isMemory && !strings.HasPrefix(trimmed, "file:")
	if isPlainFile {
		if info, statErr := os.Stat(trimmed); statErr == nil && info.IsDir() {
			return nil, fmt.Errorf("sqlite: database path %q is a directory", trimmed)
		}

		dir := filepath.Dir(trimmed)
		if dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return nil, fmt.Errorf("create sqlite directory %q: %w", dir, err)
			}
		}

		// Serialize WAL initialization and goose migrations across concurrent
		// goroutines and CLI processes booting against the same SQLite file.
		initLock, lockErr := acquireInitLock(ctx, trimmed)
		if lockErr != nil {
			return nil, lockErr
		}
		defer func() {
			if closeErr := initLock.Close(); closeErr != nil {
				slog.WarnContext(ctx, "failed to release sqlite init lock",
					slog.String("db_path", trimmed),
					slog.Any("error", closeErr),
				)
			}
		}()
	}

	dsn := buildDSN(trimmed, isMemory, isPlainFile)

	sqlDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite database: %w", err)
	}

	sqlDB.SetMaxOpenConns(1)
	sqlDB.SetMaxIdleConns(1)

	openRetryOpts := []retry.Option{
		retry.WithMaxAttempts(openRetryMaxAttempts),
		retry.WithInitialDelay(openRetryInitialDelay),
		retry.WithMaxDelay(openRetryMaxDelay),
		retry.WithRetryIf(isSQLiteBusy),
	}

	// Retrying SQLITE_BUSY/SQLITE_LOCKED here handles concurrent cold starts
	// switching a brand-new database into WAL mode or racing on first-boot DDL.
	if err := retry.Do(ctx, sqlDB.PingContext, openRetryOpts...); err != nil {
		_ = sqlDB.Close()

		return nil, fmt.Errorf("ping sqlite database: %w", err)
	}

	if err := retry.Do(ctx, func(ctx context.Context) error {
		return migrate.UpSQLite(ctx, sqlDB, Migrations, "migrations")
	}, openRetryOpts...); err != nil {
		_ = sqlDB.Close()

		return nil, fmt.Errorf("migrate sqlite database: %w", err)
	}

	if isPlainFile {
		if err := os.Chmod(trimmed, 0o600); err != nil {
			slog.WarnContext(ctx, "failed to set sqlite database file permissions",
				slog.String("db_path", trimmed),
				slog.Any("error", err),
			)
		}
	}

	closeCtx, closeCancel := context.WithCancel(context.Background())

	return &Store{
		db:          sqlDB,
		closeCtx:    closeCtx,
		closeCancel: closeCancel,
		locks:       make(map[int64]struct{}),
	}, nil
}

// Close stops any active advisory-lock renewal goroutines and closes the
// underlying SQLite database.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}

	s.lockMu.Lock()
	s.closed = true
	cancel := s.closeCancel
	s.lockMu.Unlock()

	if cancel != nil {
		cancel()
	}

	s.wg.Wait()

	if s.db == nil {
		return nil
	}

	return s.db.Close()
}

// Ping verifies connectivity to the SQLite database.
func (s *Store) Ping(ctx context.Context) error {
	if s == nil || s.db == nil {
		return errors.New("sqlite: database handle is nil")
	}

	return s.db.PingContext(ctx)
}

// PolicyRepository returns a view of s satisfying service.PolicyRepository.
// Because Go forbids two InTx methods with different parameter types on one
// struct, callers wire this view into service.NewPolicyService.
func (s *Store) PolicyRepository() service.PolicyRepository {
	return &PolicyRepo{
		store:         s,
		policyQueries: &policyQueries{db: s.db},
	}
}

// JournalRepository returns a view of s satisfying service.JournalRepository.
// Because Go forbids two InTx methods with different parameter types on one
// struct, callers wire this view into service.NewJournalService.
func (s *Store) JournalRepository() service.JournalRepository {
	return &JournalRepo{
		store:          s,
		journalQueries: &journalQueries{db: s.db},
	}
}

// TryAdvisoryLock attempts to acquire a non-blocking advisory lock for key.
//
// An in-process map prevents intra-process contention without hitting SQLite,
// and the advisory_locks table coordinates cross-process CLI invocations using
// a renewable lease so crashed processes do not hold locks indefinitely.
//
// When another caller holds the lock, it returns (nil, false, nil). When it
// acquires the lock, ownership passes to the caller, who must call unlock
// exactly once. unlock is safe to call more than once and uses a fresh
// bounded context so it still runs after ctx is canceled.
func (s *Store) TryAdvisoryLock(ctx context.Context, key int64) (unlock func() error, locked bool, err error) {
	if s == nil || s.db == nil {
		return nil, false, errors.New("sqlite: database handle is nil")
	}

	s.lockMu.Lock()
	if s.closed {
		s.lockMu.Unlock()

		return nil, false, errors.New("sqlite: store is closed")
	}
	if _, held := s.locks[key]; held {
		s.lockMu.Unlock()

		return nil, false, nil
	}
	s.locks[key] = struct{}{}
	s.lockMu.Unlock()

	releaseLocal := func() {
		s.lockMu.Lock()
		delete(s.locks, key)
		s.lockMu.Unlock()
	}

	ownerID, err := newLockOwnerID()
	if err != nil {
		releaseLocal()

		return nil, false, err
	}

	now := time.Now().UTC()
	nowStr := formatTime(now)
	expiresStr := formatTime(now.Add(advisoryLockLease))

	var acquiredOwner string
	err = s.db.QueryRowContext(
		ctx,
		upsertAdvisoryLockSQL,
		key,
		ownerID,
		nowStr,
		expiresStr,
		nowStr,
	).Scan(&acquiredOwner)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			releaseLocal()

			return nil, false, nil
		}

		// Clean up in case the upsert committed before ctx cancellation surfaced.
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		_, _ = s.db.ExecContext(
			cleanupCtx,
			`DELETE FROM advisory_locks WHERE lock_key = ? AND owner_id = ?`,
			key,
			ownerID,
		)
		cancel()

		releaseLocal()

		return nil, false, fmt.Errorf("acquire sqlite advisory lock: %w", mapError(err))
	}

	s.lockMu.Lock()
	if s.closed {
		s.lockMu.Unlock()

		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		_, _ = s.db.ExecContext(
			cleanupCtx,
			`DELETE FROM advisory_locks WHERE lock_key = ? AND owner_id = ?`,
			key,
			ownerID,
		)
		cancel()

		releaseLocal()

		return nil, false, errors.New("sqlite: store is closed")
	}
	s.wg.Add(1)
	s.lockMu.Unlock()

	renewCtx, cancelRenew := context.WithCancel(s.closeCtx)
	done := make(chan struct{})

	go func() {
		defer s.wg.Done()
		defer close(done)
		s.renewAdvisoryLock(renewCtx, key, ownerID)
	}()

	var (
		once      sync.Once
		unlockErr error
	)

	unlock = func() error {
		once.Do(func() {
			cancelRenew()
			<-done

			unlockCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
			defer cancel()

			if _, delErr := s.db.ExecContext(
				unlockCtx,
				`DELETE FROM advisory_locks WHERE lock_key = ? AND owner_id = ?`,
				key,
				ownerID,
			); delErr != nil {
				unlockErr = fmt.Errorf("release sqlite advisory lock: %w", mapError(delErr))
			}

			releaseLocal()
		})

		return unlockErr
	}

	return unlock, true, nil
}

func (s *Store) renewAdvisoryLock(ctx context.Context, key int64, ownerID string) {
	ticker := time.NewTicker(advisoryLockRenewInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			renewCtx, cancel := context.WithTimeout(ctx, cleanupTimeout)
			expiresAt := formatTime(time.Now().UTC().Add(advisoryLockLease))
			res, err := s.db.ExecContext(
				renewCtx,
				`UPDATE advisory_locks SET expires_at = ? WHERE lock_key = ? AND owner_id = ?`,
				expiresAt,
				key,
				ownerID,
			)
			cancel()

			if err != nil {
				if ctx.Err() != nil {
					return
				}

				slog.WarnContext(ctx, "failed to renew sqlite advisory lock",
					slog.Int64("lock_key", key),
					slog.Any("error", err),
				)

				continue
			}

			if rows, rowsErr := res.RowsAffected(); rowsErr == nil && rows == 0 {
				slog.WarnContext(ctx, "sqlite advisory lock lost before unlock",
					slog.Int64("lock_key", key),
				)

				return
			}
		}
	}
}

func (s *Store) withTx(ctx context.Context, label string, fn func(*sql.Tx) error) (err error) {
	if s == nil || s.db == nil {
		return errors.New("sqlite: database handle is nil")
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin %s transaction: %w", label, mapError(err))
	}

	defer func() {
		rollbackErr := tx.Rollback()
		if rollbackErr != nil && !errors.Is(rollbackErr, sql.ErrTxDone) {
			err = errors.Join(err, fmt.Errorf("rollback %s transaction: %w", label, rollbackErr))
		}
	}()

	if err := fn(tx); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit %s transaction: %w", label, mapError(err))
	}

	return nil
}

func isMemoryDSN(dsn string) bool {
	if dsn == ":memory:" || strings.HasPrefix(dsn, "file::memory:") {
		return true
	}

	if !strings.HasPrefix(dsn, "file:") {
		return false
	}

	_, rawQuery, found := strings.Cut(dsn, "?")
	if !found {
		return false
	}

	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return false
	}

	return strings.EqualFold(q.Get("mode"), "memory")
}

func buildDSN(dbPath string, isMemory, isPlainFile bool) string {
	params := []string{
		fmt.Sprintf("_busy_timeout=%d", busyTimeoutMillis),
		"_foreign_keys=on",
		"_txlock=immediate",
	}
	if !isMemory {
		params = append(params, "_journal_mode=WAL")
	}

	if isPlainFile {
		// Encode plain file paths as SQLite file: URIs so characters like '?',
		// '#', and '%' are treated as literal filename bytes rather than URI
		// query/fragment delimiters.
		escaped := sqliteURIPathReplacer.Replace(filepath.ToSlash(dbPath))

		return "file:" + escaped + "?" + strings.Join(params, "&")
	}

	sep := "?"
	if strings.Contains(dbPath, "?") {
		sep = "&"
	}

	return dbPath + sep + strings.Join(params, "&")
}

var sqliteURIPathReplacer = strings.NewReplacer(
	"%", "%25",
	"?", "%3F",
	"#", "%23",
)

func newLockOwnerID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate advisory lock owner id: %w", err)
	}

	return hex.EncodeToString(b[:]), nil
}

func acquireInitLock(ctx context.Context, dbPath string) (*state.File[struct{}], error) {
	lockFile, err := retry.DoValue(ctx, func(_ context.Context) (*state.File[struct{}], error) {
		return state.Open[struct{}](dbPath + ".init")
	},
		retry.WithMaxAttempts(initLockMaxAttempts),
		retry.WithInitialDelay(initLockInitialDelay),
		retry.WithMaxDelay(initLockMaxDelay),
		retry.WithRetryIf(func(err error) bool {
			return err != nil && strings.Contains(err.Error(), "acquire state lock")
		}),
	)
	if err != nil {
		return nil, fmt.Errorf("acquire sqlite init lock for %q: %w", dbPath, err)
	}

	return lockFile, nil
}

func isSQLiteBusy(err error) bool {
	sqliteErr, ok := errors.AsType[*sqlite.Error](err)
	if !ok {
		return false
	}

	primary := sqliteErr.Code() & 0xff

	return primary == sqlite3lib.SQLITE_BUSY || primary == sqlite3lib.SQLITE_LOCKED
}

func mapError(err error) error {
	if err == nil {
		return nil
	}

	if errors.Is(err, sql.ErrNoRows) {
		return pgx.ErrNoRows
	}

	if sqliteErr, ok := errors.AsType[*sqlite.Error](err); ok {
		switch sqliteErr.Code() {
		case sqlite3lib.SQLITE_CONSTRAINT_UNIQUE, sqlite3lib.SQLITE_CONSTRAINT_PRIMARYKEY:
			return fmt.Errorf("%w: %w", &pgconn.PgError{
				Code:    sqlStateUniqueViolation,
				Message: "unique constraint violation",
			}, err)
		case sqlite3lib.SQLITE_CONSTRAINT_FOREIGNKEY:
			return fmt.Errorf("%w: %w", &pgconn.PgError{
				Code:    sqlStateForeignKeyViolation,
				Message: "foreign key constraint violation",
			}, err)
		}
	}

	return err
}

func formatTime(t time.Time) string {
	return t.UTC().Format(timestampFormat)
}

func parseTime(raw string) (pgtype.Timestamptz, error) {
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err == nil {
		return pgtype.Timestamptz{Time: t.UTC(), Valid: true}, nil
	}

	if fallback, fallbackErr := time.Parse(sqliteTimestampFormat, raw); fallbackErr == nil {
		return pgtype.Timestamptz{Time: fallback.UTC(), Valid: true}, nil
	}

	return pgtype.Timestamptz{}, fmt.Errorf("parse sqlite timestamp %q: %w", raw, err)
}

func parseNullableTime(ns sql.NullString) (pgtype.Timestamptz, error) {
	if !ns.Valid || ns.String == "" {
		return pgtype.Timestamptz{}, nil
	}

	return parseTime(ns.String)
}

func uuidArg(id pgtype.UUID) any {
	if !id.Valid {
		return nil
	}

	return id.String()
}

func parseUUID(raw string) (pgtype.UUID, error) {
	var id pgtype.UUID
	if err := id.Scan(raw); err != nil {
		return pgtype.UUID{}, fmt.Errorf("parse sqlite uuid %q: %w", raw, err)
	}

	if !id.Valid {
		return pgtype.UUID{}, fmt.Errorf("parse sqlite uuid %q: invalid uuid", raw)
	}

	return id, nil
}

func requiredJSONArg(raw []byte) any {
	if raw == nil {
		return nil
	}

	return string(raw)
}

func optionalJSONArg(raw []byte) any {
	if len(raw) == 0 {
		return nil
	}

	return string(raw)
}

func requiredJSONBytes(raw string) []byte {
	if len(raw) == 0 {
		return nil
	}

	return []byte(raw)
}

func optionalJSONBytes(ns sql.NullString) []byte {
	if !ns.Valid || len(ns.String) == 0 {
		return nil
	}

	return []byte(ns.String)
}

func nullStringArg(s null.String) any {
	if !s.Valid {
		return nil
	}

	return s.String
}

func scanNullString(ns sql.NullString) null.String {
	if !ns.Valid {
		return null.String{}
	}

	return null.StringFrom(ns.String)
}

func boolToInt(v bool) int {
	if v {
		return 1
	}

	return 0
}

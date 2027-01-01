// Package journaldb wraps pgxpool with sqlc-generated queries, transaction
// helpers, and advisory locks for the journal_db database.
//
//go:generate go run github.com/sqlc-dev/sqlc/cmd/sqlc@v1.31.1 generate -f sqlc.yaml
package journaldb

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/firstaxel/monitoring/pkg/db"
	journalsqlc "github.com/firstaxel/monitoring/pkg/db/journal/sqlc"
)

// Migrations embeds the SQL migration files for the journal_db schema.
//
//go:embed migrations/*.sql
var Migrations embed.FS

const cleanupTimeout = 5 * time.Second

// DB provides a connection pool with query execution, transaction support,
// and advisory locks for the journal_db database.
type DB struct {
	pool *pgxpool.Pool
	*journalsqlc.Queries
}

// New creates a connection pool for url, applies opts, and pings the
// database to verify connectivity.
func New(ctx context.Context, url string, opts ...db.Option) (*DB, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("parse journal database config: %w", err)
	}

	for _, opt := range opts {
		opt(cfg)
	}

	if err := validatePoolConfig(cfg); err != nil {
		return nil, err
	}

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("create journal pool: %w", err)
	}

	if err := pool.Ping(ctx); err != nil {
		pool.Close()

		return nil, fmt.Errorf("ping journal database: %w", err)
	}

	return &DB{
		pool:    pool,
		Queries: journalsqlc.New(pool),
	}, nil
}

func validatePoolConfig(cfg *pgxpool.Config) error {
	switch {
	case cfg.MaxConns < 0:
		return errors.New("journaldb: max conns must not be negative")
	case cfg.MinConns < 0:
		return errors.New("journaldb: min conns must not be negative")
	case cfg.MaxConns > 0 && cfg.MinConns > cfg.MaxConns:
		return errors.New("journaldb: min conns must not exceed max conns")
	case cfg.MaxConnLifetime < 0:
		return errors.New("journaldb: max conn lifetime must not be negative")
	case cfg.MaxConnIdleTime < 0:
		return errors.New("journaldb: max conn idle time must not be negative")
	case cfg.HealthCheckPeriod < 0:
		return errors.New("journaldb: health check period must not be negative")
	default:
		return nil
	}
}

// Close shuts down the connection pool.
func (d *DB) Close() {
	if d == nil || d.pool == nil {
		return
	}

	d.pool.Close()
}

// Ping verifies connectivity to the database.
func (d *DB) Ping(ctx context.Context) error {
	if d == nil || d.pool == nil {
		return errors.New("journaldb: database pool is nil")
	}

	return d.pool.Ping(ctx)
}

// Notify publishes payload on the given PostgreSQL LISTEN/NOTIFY channel.
func (d *DB) Notify(ctx context.Context, channel, payload string) error {
	if d == nil || d.pool == nil {
		return errors.New("journaldb: database pool is nil")
	}

	ch := strings.TrimSpace(channel)
	if ch == "" {
		return errors.New("journaldb: notify channel must not be empty")
	}

	if _, err := d.pool.Exec(ctx, "SELECT pg_notify($1, $2)", ch, payload); err != nil {
		return fmt.Errorf("pg_notify %q: %w", ch, err)
	}

	return nil
}

// Listen acquires a dedicated connection, subscribes to channel via LISTEN,
// and invokes onPayload for each incoming notification until ctx is canceled
// or a connection error occurs.
func (d *DB) Listen(ctx context.Context, channel string, onPayload func(string)) error {
	return d.ListenReady(ctx, channel, nil, onPayload)
}

// ListenReady behaves like Listen and invokes onReady (when non-nil) once
// PostgreSQL has acknowledged the LISTEN command and the connection is ready
// to receive notifications.
func (d *DB) ListenReady(ctx context.Context, channel string, onReady func(), onPayload func(string)) error {
	if d == nil || d.pool == nil {
		return errors.New("journaldb: database pool is nil")
	}

	ch := strings.TrimSpace(channel)
	if ch == "" {
		return errors.New("journaldb: listen channel must not be empty")
	}

	conn, err := d.pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("acquire listen connection: %w", err)
	}

	ident := pgx.Identifier{ch}.Sanitize()
	if _, err := conn.Exec(ctx, "LISTEN "+ident); err != nil {
		conn.Release()

		return fmt.Errorf("listen %q: %w", ch, err)
	}

	if onReady != nil {
		onReady()
	}

	defer func() {
		unlistenCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		defer cancel()

		if _, unlistenErr := conn.Exec(unlistenCtx, "UNLISTEN "+ident); unlistenErr != nil {
			_ = conn.Conn().Close(unlistenCtx)
		}

		conn.Release()
	}()

	for {
		notification, waitErr := conn.Conn().WaitForNotification(ctx)
		if waitErr != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}

			return fmt.Errorf("wait for notification on %q: %w", ch, waitErr)
		}

		if onPayload != nil && notification != nil {
			onPayload(notification.Payload)
		}
	}
}

// TryAdvisoryLock attempts to take the session-level Postgres advisory lock
// for key on a connection dedicated to that lock.
//
// When another session holds the lock, it returns locked == false with a
// nil unlock and a nil error, and holds nothing.
//
// When it acquires the lock, ownership passes to the caller, who must call
// unlock exactly once. unlock releases the lock and returns the connection
// to the pool, using a fresh bounded context so it still works after ctx is
// canceled.
func (d *DB) TryAdvisoryLock(ctx context.Context, key int64) (unlock func() error, locked bool, err error) {
	conn, err := d.pool.Acquire(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("acquire connection: %w", err)
	}

	err = conn.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", key).Scan(&locked)
	if err != nil {
		conn.Release()

		return nil, false, fmt.Errorf("pg_try_advisory_lock: %w", err)
	}

	if !locked {
		conn.Release()

		return nil, false, nil
	}

	unlock = func() error {
		return advisoryUnlock(ctx, conn, key)
	}

	return unlock, true, nil
}

func advisoryUnlock(ctx context.Context, conn *pgxpool.Conn, key int64) error {
	defer conn.Release()

	unlockCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()

	_, err := conn.Exec(unlockCtx, "SELECT pg_advisory_unlock($1)", key)
	if err == nil {
		return nil
	}

	err = fmt.Errorf("pg_advisory_unlock: %w", err)

	// The session may still hold the lock. Closing the connection makes
	// Postgres drop the session's locks and makes the pool discard the
	// connection on release instead of handing it to another caller.
	if closeErr := conn.Conn().Close(unlockCtx); closeErr != nil {
		err = errors.Join(err, fmt.Errorf("close connection: %w", closeErr))
	}

	return err
}

// Begin starts a transaction and returns a Querier bound to it along with
// the underlying pgx.Tx. Ownership passes to the caller, who must call
// Commit or Rollback on the transaction.
func (d *DB) Begin(ctx context.Context) (journalsqlc.Querier, pgx.Tx, error) {
	tx, err := d.pool.Begin(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("begin journal transaction: %w", err)
	}

	return journalsqlc.New(tx), tx, nil
}

// InTx runs fn inside a transaction and commits it when fn succeeds. The
// transaction is rolled back if fn returns an error or panics, using a
// fresh bounded context so the rollback is still sent after ctx is
// canceled. fn borrows the Querier for the duration of the call and must
// not retain it.
func (d *DB) InTx(ctx context.Context, fn func(journalsqlc.Querier) error) (err error) {
	q, tx, err := d.Begin(ctx)
	if err != nil {
		return err
	}

	defer func() {
		rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		defer cancel()

		// After a successful commit, Rollback reports ErrTxClosed.
		rollbackErr := tx.Rollback(rollbackCtx)
		if rollbackErr != nil && !errors.Is(rollbackErr, pgx.ErrTxClosed) {
			err = errors.Join(err, fmt.Errorf("rollback journal transaction: %w", rollbackErr))
		}
	}()

	if err := fn(q); err != nil {
		return err
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit journal transaction: %w", err)
	}

	return nil
}

// Package policydb wraps pgxpool with sqlc-generated queries and transaction
// helpers for the policy_db database.
//
//go:generate go run github.com/sqlc-dev/sqlc/cmd/sqlc@v1.31.1 generate -f sqlc.yaml
package policydb

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/firstaxel/monitoring/pkg/db"
	policysqlc "github.com/firstaxel/monitoring/pkg/db/policy/sqlc"
)

// Migrations embeds the SQL migration files for the policy_db schema.
//
//go:embed migrations/*.sql
var Migrations embed.FS

const cleanupTimeout = 5 * time.Second

// DB provides a connection pool with query execution and transaction support
// for the policy_db database.
type DB struct {
	pool *pgxpool.Pool
	*policysqlc.Queries
}

// New creates a connection pool for url, applies opts, and pings the
// database to verify connectivity.
func New(ctx context.Context, url string, opts ...db.Option) (*DB, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("parse policy database config: %w", err)
	}

	for _, opt := range opts {
		opt(cfg)
	}

	if err := validatePoolConfig(cfg); err != nil {
		return nil, err
	}

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("create policy pool: %w", err)
	}

	if err := pool.Ping(ctx); err != nil {
		pool.Close()

		return nil, fmt.Errorf("ping policy database: %w", err)
	}

	return &DB{
		pool:    pool,
		Queries: policysqlc.New(pool),
	}, nil
}

func validatePoolConfig(cfg *pgxpool.Config) error {
	switch {
	case cfg.MaxConns < 0:
		return errors.New("policydb: max conns must not be negative")
	case cfg.MinConns < 0:
		return errors.New("policydb: min conns must not be negative")
	case cfg.MaxConns > 0 && cfg.MinConns > cfg.MaxConns:
		return errors.New("policydb: min conns must not exceed max conns")
	case cfg.MaxConnLifetime < 0:
		return errors.New("policydb: max conn lifetime must not be negative")
	case cfg.MaxConnIdleTime < 0:
		return errors.New("policydb: max conn idle time must not be negative")
	case cfg.HealthCheckPeriod < 0:
		return errors.New("policydb: health check period must not be negative")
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
		return errors.New("policydb: database pool is nil")
	}

	return d.pool.Ping(ctx)
}

// Begin starts a transaction and returns a Querier bound to it along with
// the underlying pgx.Tx. Ownership passes to the caller, who must call
// Commit or Rollback on the transaction.
func (d *DB) Begin(ctx context.Context) (policysqlc.Querier, pgx.Tx, error) {
	tx, err := d.pool.Begin(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("begin policy transaction: %w", err)
	}

	return policysqlc.New(tx), tx, nil
}

// InTx runs fn inside a transaction and commits it when fn succeeds. The
// transaction is rolled back if fn returns an error or panics, using a
// fresh bounded context so the rollback is still sent after ctx is
// canceled. fn borrows the Querier for the duration of the call and must
// not retain it.
func (d *DB) InTx(ctx context.Context, fn func(policysqlc.Querier) error) (err error) {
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
			err = errors.Join(err, fmt.Errorf("rollback policy transaction: %w", rollbackErr))
		}
	}()

	if err := fn(q); err != nil {
		return err
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit policy transaction: %w", err)
	}

	return nil
}

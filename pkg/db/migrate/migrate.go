// Package migrate applies embedded goose SQL migrations to PostgreSQL and
// SQLite databases.
package migrate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"
)

// UpPostgres runs all pending up migrations from migrations (scoped to dir when
// non-empty and not ".") against the PostgreSQL database at dsn.
func UpPostgres(ctx context.Context, dsn string, migrations fs.FS, dir string) error {
	if strings.TrimSpace(dsn) == "" {
		return errors.New("migrate: postgres dsn must not be empty")
	}

	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return fmt.Errorf("parse postgres dsn: %w", err)
	}

	db := stdlib.OpenDB(*cfg)
	defer func() { _ = db.Close() }()

	locker, err := lock.NewPostgresSessionLocker()
	if err != nil {
		return fmt.Errorf("create postgres migration locker: %w", err)
	}

	return up(ctx, goose.DialectPostgres, db, migrations, dir, goose.WithSessionLocker(locker))
}

// UpSQLite runs all pending up migrations from migrations (scoped to dir when
// non-empty and not ".") against an open SQLite *sql.DB without closing it.
func UpSQLite(ctx context.Context, db *sql.DB, migrations fs.FS, dir string) error {
	if db == nil {
		return errors.New("migrate: sqlite db must not be nil")
	}

	return up(ctx, goose.DialectSQLite3, db, migrations, dir)
}

func up(ctx context.Context, dialect goose.Dialect, db *sql.DB, migrations fs.FS, dir string, opts ...goose.ProviderOption) error {
	if migrations == nil {
		return errors.New("migrate: migrations filesystem must not be nil")
	}

	fsys := migrations
	if dir != "" && dir != "." {
		sub, err := fs.Sub(migrations, dir)
		if err != nil {
			return fmt.Errorf("sub migrations dir %q: %w", dir, err)
		}

		fsys = sub
	}

	providerOpts := make([]goose.ProviderOption, 0, len(opts)+1)
	providerOpts = append(providerOpts, goose.WithSlog(slog.Default()))
	providerOpts = append(providerOpts, opts...)

	provider, err := goose.NewProvider(dialect, db, fsys, providerOpts...)
	if err != nil {
		return fmt.Errorf("create %s migration provider: %w", dialect, err)
	}

	results, err := provider.Up(ctx)
	if err != nil {
		return fmt.Errorf("apply %s migrations: %w", dialect, err)
	}

	for _, res := range results {
		var (
			version int64
			path    string
		)

		if res.Source != nil {
			version = res.Source.Version
			path = res.Source.Path
		}

		slog.InfoContext(ctx, "applied database migration",
			slog.String("dialect", string(dialect)),
			slog.Int64("version", version),
			slog.String("path", path),
			slog.Duration("duration", res.Duration),
		)
	}

	return nil
}

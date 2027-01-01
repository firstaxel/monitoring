package migrate_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"io/fs"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5"
	_ "modernc.org/sqlite"

	journaldb "github.com/firstaxel/monitoring/pkg/db/journal"
	"github.com/firstaxel/monitoring/pkg/db/migrate"
	policydb "github.com/firstaxel/monitoring/pkg/db/policy"
	"github.com/firstaxel/monitoring/pkg/db/sqlite"
)

func TestUpValidationErrors(t *testing.T) {
	ctx := context.Background()

	if err := migrate.UpPostgres(ctx, "   ", policydb.Migrations, "migrations"); err == nil {
		t.Fatal("expected error for empty postgres DSN")
	}

	if err := migrate.UpPostgres(ctx, "://bad-dsn", policydb.Migrations, "migrations"); err == nil {
		t.Fatal("expected error for invalid postgres DSN")
	}

	if err := migrate.UpSQLite(ctx, nil, sqlite.Migrations, "migrations"); err == nil {
		t.Fatal("expected error for nil sqlite db")
	}

	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open memory sqlite: %v", err)
	}
	defer func() { _ = db.Close() }()

	if err := migrate.UpSQLite(ctx, db, nil, "migrations"); err == nil {
		t.Fatal("expected error for nil migrations fs")
	}

	if err := migrate.UpSQLite(ctx, db, sqlite.Migrations, "does-not-exist"); err == nil {
		t.Fatal("expected error for nonexistent migrations dir")
	}

	// Verify UpSQLite did not close the caller-owned *sql.DB on error.
	if err := db.PingContext(ctx); err != nil {
		t.Fatalf("expected caller sqlite db to remain open after error: %v", err)
	}
}

func TestUpSQLiteIdempotentAndSubDirs(t *testing.T) {
	ctx := context.Background()

	t.Run("dir scoped migrations", func(t *testing.T) {
		db, err := sql.Open("sqlite", ":memory:")
		if err != nil {
			t.Fatalf("open memory sqlite: %v", err)
		}
		defer func() { _ = db.Close() }()
		db.SetMaxOpenConns(1)

		if err := migrate.UpSQLite(ctx, db, sqlite.Migrations, "migrations"); err != nil {
			t.Fatalf("first UpSQLite failed: %v", err)
		}

		// Calling UpSQLite a second time must be idempotent.
		if err := migrate.UpSQLite(ctx, db, sqlite.Migrations, "migrations"); err != nil {
			t.Fatalf("second UpSQLite failed: %v", err)
		}

		// Caller's *sql.DB must still be open and usable.
		var count int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM goose_db_version`).Scan(&count); err != nil {
			t.Fatalf("query goose_db_version after UpSQLite: %v", err)
		}
		if count < 2 {
			t.Fatalf("expected goose_db_version to record initial + migration rows, got %d", count)
		}
	})

	t.Run("root fs with empty and dot dir", func(t *testing.T) {
		sub, err := fs.Sub(sqlite.Migrations, "migrations")
		if err != nil {
			t.Fatalf("fs.Sub: %v", err)
		}

		for _, dir := range []string{"", "."} {
			db, openErr := sql.Open("sqlite", ":memory:")
			if openErr != nil {
				t.Fatalf("open memory sqlite: %v", openErr)
			}
			db.SetMaxOpenConns(1)

			if err := migrate.UpSQLite(ctx, db, sub, dir); err != nil {
				_ = db.Close()
				t.Fatalf("UpSQLite with dir=%q failed: %v", dir, err)
			}
			_ = db.Close()
		}
	})

	t.Run("invalid sql migration returns error", func(t *testing.T) {
		badFS := fstest.MapFS{
			"migrations/20261231000001_bad.sql": &fstest.MapFile{
				Data: []byte("-- +goose Up\nCREATE TABLE broken (\n"),
			},
		}

		db, openErr := sql.Open("sqlite", ":memory:")
		if openErr != nil {
			t.Fatalf("open memory sqlite: %v", openErr)
		}
		defer func() { _ = db.Close() }()
		db.SetMaxOpenConns(1)

		if err := migrate.UpSQLite(ctx, db, badFS, "migrations"); err == nil {
			t.Fatal("expected error for broken SQL migration")
		}
	})
}

func TestUpPostgresConcurrentAndIdempotent(t *testing.T) {
	adminURL := strings.TrimSpace(os.Getenv("MIGRATE_TEST_ADMIN_URL"))
	if adminURL == "" {
		adminURL = "postgres://postgres:postgres@127.0.0.1:5433/postgres?sslmode=disable"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	adminConn, err := pgx.Connect(ctx, adminURL)
	if err != nil {
		if os.Getenv("E2E_REQUIRE_DB") == "1" {
			t.Fatalf("postgres unreachable: %v", err)
		}
		t.Skipf("skipping postgres migration test: %v", err)
	}
	defer func() { _ = adminConn.Close(ctx) }()

	var suffix [6]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		t.Fatalf("rand: %v", err)
	}
	testDBName := "migrate_test_" + hex.EncodeToString(suffix[:])

	if _, err := adminConn.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{testDBName}.Sanitize()); err != nil {
		t.Fatalf("create test db %s: %v", testDBName, err)
	}
	t.Cleanup(func() {
		dropCtx, dropCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer dropCancel()
		_, _ = adminConn.Exec(dropCtx, "DROP DATABASE IF EXISTS "+pgx.Identifier{testDBName}.Sanitize()+" WITH (FORCE)")
	})

	u, err := url.Parse(adminURL)
	if err != nil {
		t.Fatalf("parse admin url: %v", err)
	}
	u.Path = "/" + testDBName
	testDSN := u.String()

	// Race 6 concurrent replicas applying embedded migrations simultaneously.
	const replicas = 6
	var wg sync.WaitGroup
	errCh := make(chan error, replicas)
	start := make(chan struct{})

	for range replicas {
		wg.Go(func() {
			<-start
			if upErr := migrate.UpPostgres(ctx, testDSN, policydb.Migrations, "migrations"); upErr != nil {
				errCh <- upErr
			}
		})
	}
	close(start)
	wg.Wait()
	close(errCh)

	for upErr := range errCh {
		t.Errorf("concurrent UpPostgres replica failed: %v", upErr)
	}

	// Re-run idempotently.
	if err := migrate.UpPostgres(ctx, testDSN, policydb.Migrations, "migrations"); err != nil {
		t.Fatalf("idempotent re-run UpPostgres failed: %v", err)
	}

	// Also verify journal embedded migrations on a fresh second DB.
	journalDBName := "migrate_journal_" + hex.EncodeToString(suffix[:])
	if _, err := adminConn.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{journalDBName}.Sanitize()); err != nil {
		t.Fatalf("create journal test db: %v", err)
	}
	t.Cleanup(func() {
		dropCtx, dropCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer dropCancel()
		_, _ = adminConn.Exec(dropCtx, "DROP DATABASE IF EXISTS "+pgx.Identifier{journalDBName}.Sanitize()+" WITH (FORCE)")
	})

	u.Path = "/" + journalDBName
	if err := migrate.UpPostgres(ctx, u.String(), journaldb.Migrations, "migrations"); err != nil {
		t.Fatalf("journal UpPostgres failed: %v", err)
	}

	// Verify canceled context fails cleanly rather than hanging.
	canceledCtx, cancelNow := context.WithCancel(ctx)
	cancelNow()
	if err := migrate.UpPostgres(canceledCtx, u.String(), journaldb.Migrations, "migrations"); err == nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled error, got: %v", err)
	}
}

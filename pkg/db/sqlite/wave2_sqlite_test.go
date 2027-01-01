package sqlite_test

import (
	"bytes"
	"database/sql"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	_ "modernc.org/sqlite"

	"github.com/firstaxel/monitoring/pkg/db"
	journalsqlc "github.com/firstaxel/monitoring/pkg/db/journal/sqlc"
	policysqlc "github.com/firstaxel/monitoring/pkg/db/policy/sqlc"
	"github.com/firstaxel/monitoring/pkg/db/sqlite"
	"github.com/firstaxel/monitoring/pkg/policy"
	"github.com/firstaxel/monitoring/pkg/service"
)

func TestConnectorSecretsCRUD(t *testing.T) {
	ctx := t.Context()
	store, err := sqlite.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = store.Close() }()

	repo := store.PolicyRepository()
	orgA := mustUUID(t)
	orgB := mustUUID(t)

	// Empty list initially.
	names, err := repo.ListConnectorSecretNames(ctx, orgA)
	if err != nil || len(names) != 0 {
		t.Fatalf("expected empty secret list, got %v err=%v", names, err)
	}

	// Missing secret returns db.IsNotFound.
	if _, err := repo.GetConnectorSecret(ctx, policysqlc.GetConnectorSecretParams{OrgID: orgA, Name: "missing"}); !db.IsNotFound(err) {
		t.Fatalf("expected db.IsNotFound, got %v", err)
	}

	// Upsert two secrets in orgA and one in orgB.
	ct1 := []byte{1, 2, 3, 4}
	ct2 := []byte{5, 6, 7, 8}
	created, err := repo.UpsertConnectorSecret(ctx, policysqlc.UpsertConnectorSecretParams{
		OrgID:      orgA,
		Name:       "github_token",
		Ciphertext: ct1,
	})
	if err != nil {
		t.Fatalf("UpsertConnectorSecret github_token: %v", err)
	}
	if !bytes.Equal(created.Ciphertext, ct1) || !created.CreatedAt.Valid || !created.UpdatedAt.Valid {
		t.Fatalf("unexpected created secret: %+v", created)
	}

	if _, err := repo.UpsertConnectorSecret(ctx, policysqlc.UpsertConnectorSecretParams{
		OrgID:      orgA,
		Name:       "aws_key",
		Ciphertext: []byte{9, 9},
	}); err != nil {
		t.Fatalf("UpsertConnectorSecret aws_key: %v", err)
	}
	if _, err := repo.UpsertConnectorSecret(ctx, policysqlc.UpsertConnectorSecretParams{
		OrgID:      orgB,
		Name:       "other_org_secret",
		Ciphertext: []byte{7, 7},
	}); err != nil {
		t.Fatalf("UpsertConnectorSecret orgB: %v", err)
	}

	// Update existing secret ciphertext preserves created_at.
	time.Sleep(2 * time.Millisecond)
	updated, err := repo.UpsertConnectorSecret(ctx, policysqlc.UpsertConnectorSecretParams{
		OrgID:      orgA,
		Name:       "github_token",
		Ciphertext: ct2,
	})
	if err != nil {
		t.Fatalf("UpsertConnectorSecret update: %v", err)
	}
	if !bytes.Equal(updated.Ciphertext, ct2) {
		t.Fatalf("expected updated ciphertext %x, got %x", ct2, updated.Ciphertext)
	}
	if !updated.CreatedAt.Time.Equal(created.CreatedAt.Time) {
		t.Fatalf("expected created_at preserved: before=%v after=%v", created.CreatedAt.Time, updated.CreatedAt.Time)
	}

	// Get and verify isolation.
	got, err := repo.GetConnectorSecret(ctx, policysqlc.GetConnectorSecretParams{OrgID: orgA, Name: "github_token"})
	if err != nil || !bytes.Equal(got.Ciphertext, ct2) {
		t.Fatalf("GetConnectorSecret: %+v err=%v", got, err)
	}
	if _, err := repo.GetConnectorSecret(ctx, policysqlc.GetConnectorSecretParams{OrgID: orgB, Name: "github_token"}); !db.IsNotFound(err) {
		t.Fatalf("expected org isolation on GetConnectorSecret, got %v", err)
	}

	// List returns sorted names scoped to orgA.
	names, err = repo.ListConnectorSecretNames(ctx, orgA)
	if err != nil || !slices.Equal(names, []string{"aws_key", "github_token"}) {
		t.Fatalf("unexpected ListConnectorSecretNames: %v err=%v", names, err)
	}

	// Delete returns 1 first time, 0 second time.
	affected, err := repo.DeleteConnectorSecret(ctx, policysqlc.DeleteConnectorSecretParams{OrgID: orgA, Name: "github_token"})
	if err != nil || affected != 1 {
		t.Fatalf("DeleteConnectorSecret first: affected=%d err=%v", affected, err)
	}
	affected, err = repo.DeleteConnectorSecret(ctx, policysqlc.DeleteConnectorSecretParams{OrgID: orgA, Name: "github_token"})
	if err != nil || affected != 0 {
		t.Fatalf("DeleteConnectorSecret second: affected=%d err=%v", affected, err)
	}
}

func TestSnapshotsPrunedAtMigrationAndPruning(t *testing.T) {
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "prune.db")

	store, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = store.Close() }()

	repo := store.JournalRepository()
	tenantA := mustUUID(t)
	tenantB := mustUUID(t)
	tenantNoSnapshots := mustUUID(t)

	createRun := func(tenant pgtype.UUID) pgtype.UUID {
		rid := mustUUID(t)
		if _, err := repo.CreateRun(ctx, journalsqlc.CreateRunParams{
			ID:            rid,
			TenantID:      tenant,
			ClientName:    "test",
			TargetCommand: "cmd",
			Status:        service.RunStatusCompleted,
		}); err != nil {
			t.Fatalf("CreateRun: %v", err)
		}
		return rid
	}

	runA := createRun(tenantA)
	runB := createRun(tenantB)
	runNoSnap := createRun(tenantNoSnapshots)

	expiredActID := mustUUID(t)
	freshActID := mustUUID(t)

	for _, p := range []journalsqlc.CreateActionParams{
		{
			ID:              expiredActID,
			RunID:           runA,
			SeqNum:          1,
			ToolName:        "write_file",
			AdapterName:     "filesystem",
			Classification:  string(policy.Reversible),
			ArgumentsJson:   []byte(`{"path":"/tmp/a"}`),
			BeforeStateJson: []byte(`{"content":"old"}`),
			AfterStateJson:  []byte(`{"content":"new"}`),
			InversePlanJson: []byte(`{"op":"restore"}`),
			Status:          service.ActionStatusExecuted,
		},
		{
			ID:              freshActID,
			RunID:           runA,
			SeqNum:          2,
			ToolName:        "write_file",
			AdapterName:     "filesystem",
			Classification:  string(policy.Reversible),
			ArgumentsJson:   []byte(`{"path":"/tmp/b"}`),
			BeforeStateJson: []byte(`{"content":"fresh-old"}`),
			Status:          service.ActionStatusExecuted,
		},
		{
			ID:              mustUUID(t),
			RunID:           runB,
			SeqNum:          1,
			ToolName:        "edit_file",
			AdapterName:     "filesystem",
			Classification:  string(policy.Reversible),
			ArgumentsJson:   []byte(`{"path":"/tmp/c"}`),
			BeforeStateJson: []byte(`{"content":"b-old"}`),
			Status:          service.ActionStatusExecuted,
		},
		{
			ID:             mustUUID(t),
			RunID:          runNoSnap,
			SeqNum:         1,
			ToolName:       "read_file",
			AdapterName:    "filesystem",
			Classification: string(policy.ReadOnly),
			ArgumentsJson:  []byte(`{"path":"/tmp/r"}`),
			Status:         service.ActionStatusExecuted,
		},
	} {
		if _, err := repo.CreateAction(ctx, p); err != nil {
			t.Fatalf("CreateAction: %v", err)
		}
	}

	// Backdate expiredActID to 45 days ago using raw SQLite handle.
	rawDB, err := sql.Open("sqlite", dbPath+"?_busy_timeout=5000")
	if err != nil {
		t.Fatalf("raw open: %v", err)
	}
	defer func() { _ = rawDB.Close() }()

	oldTime := time.Now().UTC().AddDate(0, 0, -45).Format("2006-01-02T15:04:05.000000000Z")
	if _, err := rawDB.ExecContext(ctx, `UPDATE actions SET created_at = ? WHERE id = ?`, oldTime, expiredActID.String()); err != nil {
		t.Fatalf("backdate expired action: %v", err)
	}

	// ListTenantIDsWithUnprunedSnapshots must contain tenantA and tenantB, NOT tenantNoSnapshots.
	tenants, err := repo.ListTenantIDsWithUnprunedSnapshots(ctx)
	if err != nil {
		t.Fatalf("ListTenantIDsWithUnprunedSnapshots: %v", err)
	}
	if len(tenants) != 2 {
		t.Fatalf("expected 2 tenants with unpruned snapshots, got %d: %+v", len(tenants), tenants)
	}

	cutoff := time.Now().UTC().AddDate(0, 0, -30)
	pruned, err := repo.PruneExpiredActionSnapshots(ctx, journalsqlc.PruneExpiredActionSnapshotsParams{
		TenantID:  tenantA,
		CreatedAt: pgtype.Timestamptz{Time: cutoff, Valid: true},
	})
	if err != nil || pruned != 1 {
		t.Fatalf("PruneExpiredActionSnapshots: pruned=%d err=%v", pruned, err)
	}

	// Second call is a no-op returning 0.
	prunedAgain, err := repo.PruneExpiredActionSnapshots(ctx, journalsqlc.PruneExpiredActionSnapshotsParams{
		TenantID:  tenantA,
		CreatedAt: pgtype.Timestamptz{Time: cutoff, Valid: true},
	})
	if err != nil || prunedAgain != 0 {
		t.Fatalf("second PruneExpiredActionSnapshots: pruned=%d err=%v", prunedAgain, err)
	}

	// Verify expired row keeps audit columns intact while snapshots are nulled and snapshots_pruned_at stamped.
	actions, err := repo.ListActionsByRun(ctx, runA)
	if err != nil || len(actions) != 2 {
		t.Fatalf("ListActionsByRun: len=%d err=%v", len(actions), err)
	}
	expired := actions[0]
	if expired.ID != expiredActID || expired.ToolName != "write_file" || string(expired.ArgumentsJson) != `{"path":"/tmp/a"}` {
		t.Fatalf("audit columns corrupted on pruned row: %+v", expired)
	}
	if expired.BeforeStateJson != nil || expired.AfterStateJson != nil || expired.InversePlanJson != nil {
		t.Fatalf("expected snapshots nulled on expired row: %+v", expired)
	}
	if !expired.SnapshotsPrunedAt.Valid {
		t.Fatal("expected snapshots_pruned_at stamped on expired row")
	}

	// Fresh row remains completely untouched.
	fresh := actions[1]
	if fresh.ID != freshActID || string(fresh.BeforeStateJson) != `{"content":"fresh-old"}` || fresh.SnapshotsPrunedAt.Valid {
		t.Fatalf("fresh row should be untouched: %+v", fresh)
	}

	// Confirm tenantB still present with unpruned snapshots.
	remaining, err := repo.ListTenantIDsWithUnprunedSnapshots(ctx)
	if err != nil || len(remaining) != 2 {
		t.Fatalf("expected both tenantA (fresh) and tenantB remaining, got %+v err=%v", remaining, err)
	}
}

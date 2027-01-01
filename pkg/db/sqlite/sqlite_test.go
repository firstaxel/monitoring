package sqlite_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	null "github.com/aarondl/null/v9"
	"github.com/jackc/pgx/v5/pgtype"
	_ "modernc.org/sqlite"

	"github.com/firstaxel/monitoring/pkg/adapter"
	"github.com/firstaxel/monitoring/pkg/db"
	journalsqlc "github.com/firstaxel/monitoring/pkg/db/journal/sqlc"
	policysqlc "github.com/firstaxel/monitoring/pkg/db/policy/sqlc"
	"github.com/firstaxel/monitoring/pkg/db/sqlite"
	"github.com/firstaxel/monitoring/pkg/policy"
	"github.com/firstaxel/monitoring/pkg/service"
)

func mustUUID(t *testing.T) pgtype.UUID {
	t.Helper()

	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatalf("rand uuid: %v", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80

	return pgtype.UUID{Bytes: b, Valid: true}
}

func TestOpenEdgeCases(t *testing.T) {
	ctx := context.Background()

	if _, err := sqlite.Open(ctx, "   "); err == nil {
		t.Fatal("expected error for empty dbPath")
	}

	// Directory path should fail cleanly.
	dir := t.TempDir()
	if _, err := sqlite.Open(ctx, dir); err == nil {
		t.Fatal("expected error when opening a directory as sqlite db")
	}

	// Nested non-existent parent directory should be created with 0o700 and DB file with 0o600.
	nestedDir := filepath.Join(dir, "sub", "data")
	dbPath := filepath.Join(nestedDir, "undo.db")
	store, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open(%q): %v", dbPath, err)
	}
	if err := store.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if runtime.GOOS != "windows" {
		dirInfo, statErr := os.Stat(nestedDir)
		if statErr != nil {
			t.Fatalf("stat nested dir: %v", statErr)
		}
		if perm := dirInfo.Mode().Perm(); perm != 0o700 {
			t.Fatalf("expected parent dir mode 0700, got %04o", perm)
		}

		fileInfo, statErr := os.Stat(dbPath)
		if statErr != nil {
			t.Fatalf("stat db file: %v", statErr)
		}
		if perm := fileInfo.Mode().Perm(); perm != 0o600 {
			t.Fatalf("expected db file mode 0600, got %04o", perm)
		}
	}

	// Reopening the same DB must succeed idempotently.
	store2, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("reopen(%q): %v", dbPath, err)
	}
	defer func() { _ = store2.Close() }()

	// Verify WAL mode and foreign_keys pragma via raw handle.
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("raw open: %v", err)
	}
	defer func() { _ = rawDB.Close() }()

	var journalMode string
	if err := rawDB.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journalMode); err != nil {
		t.Fatalf("pragma journal_mode: %v", err)
	}
	if journalMode != "wal" {
		t.Fatalf("expected wal journal_mode, got %q", journalMode)
	}

	// Memory DSN variants.
	for _, memDSN := range []string{":memory:", "file::memory:?cache=shared", "file:memtest?mode=memory&cache=shared"} {
		memStore, memErr := sqlite.Open(ctx, memDSN)
		if memErr != nil {
			t.Fatalf("Open(%q): %v", memDSN, memErr)
		}
		if pingErr := memStore.Ping(ctx); pingErr != nil {
			t.Fatalf("Ping(%q): %v", memDSN, pingErr)
		}
		if closeErr := memStore.Close(); closeErr != nil {
			t.Fatalf("Close(%q): %v", memDSN, closeErr)
		}
	}

	// Plain file path containing spaces, '#', '?', and '%' (URI special chars).
	for _, specialPath := range []string{
		filepath.Join(dir, "my folder #1", "agent undo.db"),
		filepath.Join(dir, "query?dir", "what?db.sqlite"),
		filepath.Join(dir, "100%safe", "50%off.db"),
	} {
		specialStore, openErr := sqlite.Open(ctx, specialPath)
		if openErr != nil {
			t.Fatalf("Open(%q): %v", specialPath, openErr)
		}
		if _, statErr := os.Stat(specialPath); statErr != nil {
			_ = specialStore.Close()
			t.Fatalf("expected sqlite file at %q: %v", specialPath, statErr)
		}
		// Verify foreign keys are actually enabled on this store (FK violation must fail).
		_, fkErr := specialStore.JournalRepository().CreateAction(ctx, journalsqlc.CreateActionParams{
			ID: mustUUID(t), RunID: mustUUID(t), SeqNum: 1, ToolName: "write_file", AdapterName: "filesystem",
			Classification: string(policy.Reversible), ArgumentsJson: []byte(`{}`), Status: service.ActionStatusExecuted,
		})
		if !db.IsForeignKeyViolation(fkErr) {
			_ = specialStore.Close()
			t.Fatalf("expected foreign_keys=on for %q, got err=%v", specialPath, fkErr)
		}
		if closeErr := specialStore.Close(); closeErr != nil {
			t.Fatalf("Close(%q): %v", specialPath, closeErr)
		}
	}
}

func TestOpenConcurrentColdStart(t *testing.T) {
	ctx := context.Background()
	for round := range 5 {
		dbPath := filepath.Join(t.TempDir(), "concurrent_cold.db")

		const workers = 12
		var wg sync.WaitGroup
		errCh := make(chan error, workers)
		start := make(chan struct{})

		for range workers {
			wg.Go(func() {
				<-start
				s, err := sqlite.Open(ctx, dbPath)
				if err != nil {
					errCh <- err
					return
				}
				if closeErr := s.Close(); closeErr != nil {
					errCh <- closeErr
				}
			})
		}
		close(start)
		wg.Wait()
		close(errCh)

		for err := range errCh {
			t.Errorf("round %d concurrent cold Open failed: %v", round, err)
		}
	}
}

func TestPolicyRepositoryParityAndEdgeCases(t *testing.T) {
	ctx := context.Background()
	store, err := sqlite.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = store.Close() }()

	repo := store.PolicyRepository()
	tenantID := mustUUID(t)

	// Missing policy -> db.IsNotFound.
	if _, err := repo.GetPolicy(ctx, tenantID); !db.IsNotFound(err) {
		t.Fatalf("expected db.IsNotFound, got %v", err)
	}

	cfg1 := []byte(`{"default_classification":"IRREVERSIBLE"}`)
	cfg2 := []byte(`{"default_classification":"IRREVERSIBLE","rules":[{"pattern":"read_*","classification":"READ_ONLY"}]}`)

	// Upsert v1 + InsertPolicyVersion in a transaction.
	var p1 policysqlc.Policy
	err = repo.InTx(ctx, func(q policysqlc.Querier) error {
		var txErr error
		p1, txErr = q.UpsertPolicy(ctx, policysqlc.UpsertPolicyParams{
			TenantID:   tenantID,
			ConfigJson: cfg1,
		})
		if txErr != nil {
			return txErr
		}
		_, txErr = q.InsertPolicyVersion(ctx, policysqlc.InsertPolicyVersionParams{
			ID:         mustUUID(t),
			TenantID:   tenantID,
			Version:    p1.Version,
			ConfigJson: cfg1,
			ChangeNote: null.String{},
		})
		return txErr
	})
	if err != nil {
		t.Fatalf("InTx v1: %v", err)
	}
	if p1.Version != 1 || string(p1.ConfigJson) != string(cfg1) || !p1.UpdatedAt.Valid {
		t.Fatalf("unexpected v1 policy: %+v", p1)
	}

	// Upsert v2 + duplicate version unique violation check.
	note := "allow read tools"
	err = repo.InTx(ctx, func(q policysqlc.Querier) error {
		p2, txErr := q.UpsertPolicy(ctx, policysqlc.UpsertPolicyParams{
			TenantID:   tenantID,
			ConfigJson: cfg2,
		})
		if txErr != nil {
			return txErr
		}
		if p2.Version != 2 {
			t.Fatalf("expected version 2, got %d", p2.Version)
		}

		// Inserting duplicate (tenant_id, version=1) must map to db.IsUniqueViolation.
		_, dupErr := q.InsertPolicyVersion(ctx, policysqlc.InsertPolicyVersionParams{
			ID:         mustUUID(t),
			TenantID:   tenantID,
			Version:    1,
			ConfigJson: cfg1,
			ChangeNote: null.StringFrom("dup"),
		})
		if !db.IsUniqueViolation(dupErr) {
			t.Fatalf("expected db.IsUniqueViolation for duplicate (tenant_id, version), got %v", dupErr)
		}

		_, txErr = q.InsertPolicyVersion(ctx, policysqlc.InsertPolicyVersionParams{
			ID:         mustUUID(t),
			TenantID:   tenantID,
			Version:    p2.Version,
			ConfigJson: cfg2,
			ChangeNote: null.StringFrom(note),
		})
		return txErr
	})
	if err != nil {
		t.Fatalf("InTx v2: %v", err)
	}

	// ListPolicyVersions must be ordered version DESC with nullable change_note intact.
	versions, err := repo.ListPolicyVersions(ctx, tenantID)
	if err != nil {
		t.Fatalf("ListPolicyVersions: %v", err)
	}
	if len(versions) != 2 {
		t.Fatalf("expected 2 versions, got %d", len(versions))
	}
	if versions[0].Version != 2 || !versions[0].ChangeNote.Valid || versions[0].ChangeNote.String != note {
		t.Fatalf("unexpected version[0]: %+v", versions[0])
	}
	if versions[1].Version != 1 || versions[1].ChangeNote.Valid {
		t.Fatalf("unexpected version[1]: %+v", versions[1])
	}

	// InTx error rollback must leave policy at version 2.
	sentinel := errors.New("abort tx")
	err = repo.InTx(ctx, func(q policysqlc.Querier) error {
		if _, txErr := q.UpsertPolicy(ctx, policysqlc.UpsertPolicyParams{
			TenantID:   tenantID,
			ConfigJson: cfg1,
		}); txErr != nil {
			return txErr
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected sentinel error, got %v", err)
	}
	got, err := repo.GetPolicy(ctx, tenantID)
	if err != nil {
		t.Fatalf("GetPolicy after rollback: %v", err)
	}
	if got.Version != 2 {
		t.Fatalf("expected version to remain 2 after tx rollback, got %d", got.Version)
	}

	// InTx panic rollback must roll back and re-panic cleanly.
	didPanic := false
	func() {
		defer func() {
			if r := recover(); r != nil {
				didPanic = true
			}
		}()
		_ = repo.InTx(ctx, func(q policysqlc.Querier) error {
			_, _ = q.UpsertPolicy(ctx, policysqlc.UpsertPolicyParams{
				TenantID:   tenantID,
				ConfigJson: cfg1,
			})
			panic("boom")
		})
	}()
	if !didPanic {
		t.Fatal("expected panic to propagate from InTx")
	}
	got, err = repo.GetPolicy(ctx, tenantID)
	if err != nil || got.Version != 2 {
		t.Fatalf("expected version 2 after panic rollback, got v=%d err=%v", got.Version, err)
	}

	// NOT NULL primary key check (invalid pgtype.UUID passes nil).
	err = repo.InTx(ctx, func(q policysqlc.Querier) error {
		_, txErr := q.UpsertPolicy(ctx, policysqlc.UpsertPolicyParams{
			TenantID:   pgtype.UUID{},
			ConfigJson: cfg1,
		})
		return txErr
	})
	if err == nil {
		t.Fatal("expected error inserting NULL tenant_id into NOT NULL TEXT PRIMARY KEY")
	}
}

func TestJournalRepositoryParityAndEdgeCases(t *testing.T) {
	ctx := context.Background()
	store, err := sqlite.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = store.Close() }()

	repo := store.JournalRepository()
	tenantA := mustUUID(t)
	tenantB := mustUUID(t)

	// Empty tenant GetDashboardStats must return zeros (not error or NULL scan error).
	emptyStats, err := repo.GetDashboardStats(ctx, tenantA)
	if err != nil {
		t.Fatalf("GetDashboardStats on empty tenant: %v", err)
	}
	if emptyStats.ActiveRuns != 0 || emptyStats.BlockedActions != 0 || emptyStats.ReversibleWrites != 0 || emptyStats.RolledBackActions != 0 {
		t.Fatalf("expected all-zero empty stats, got %+v", emptyStats)
	}

	// Create two runs quickly (sub-second ordering check).
	run1ID := mustUUID(t)
	run1, err := repo.CreateRun(ctx, journalsqlc.CreateRunParams{
		ID:            run1ID,
		TenantID:      tenantA,
		ClientName:    "claude-code",
		TargetCommand: "fake-mcp-1",
		DryRun:        false,
		Status:        service.RunStatusActive,
	})
	if err != nil {
		t.Fatalf("CreateRun 1: %v", err)
	}

	time.Sleep(2 * time.Millisecond)

	run2ID := mustUUID(t)
	run2, err := repo.CreateRun(ctx, journalsqlc.CreateRunParams{
		ID:            run2ID,
		TenantID:      tenantA,
		ClientName:    "cursor",
		TargetCommand: "fake-mcp-2",
		DryRun:        true,
		Status:        service.RunStatusActive,
	})
	if err != nil {
		t.Fatalf("CreateRun 2: %v", err)
	}
	if !run2.DryRun || run1.DryRun {
		t.Fatalf("dry_run bool round-trip mismatch: run1=%v run2=%v", run1.DryRun, run2.DryRun)
	}

	// Tenant isolation on GetRun & UpdateRunStatus.
	if _, err := repo.GetRun(ctx, journalsqlc.GetRunParams{ID: run1ID, TenantID: tenantB}); !db.IsNotFound(err) {
		t.Fatalf("expected db.IsNotFound for wrong tenant, got %v", err)
	}
	if _, err := repo.UpdateRunStatus(ctx, journalsqlc.UpdateRunStatusParams{ID: run1ID, Status: service.RunStatusCompleted, TenantID: tenantB}); !db.IsNotFound(err) {
		t.Fatalf("expected db.IsNotFound for UpdateRunStatus wrong tenant, got %v", err)
	}

	// Foreign key violation for nonexistent run_id.
	_, fkErr := repo.CreateAction(ctx, journalsqlc.CreateActionParams{
		ID:             mustUUID(t),
		RunID:          mustUUID(t),
		SeqNum:         1,
		ToolName:       "write_file",
		AdapterName:    "filesystem",
		Classification: string(policy.Reversible),
		ArgumentsJson:  []byte(`{}`),
		Status:         service.ActionStatusExecuted,
	})
	if !db.IsForeignKeyViolation(fkErr) {
		t.Fatalf("expected db.IsForeignKeyViolation for missing run_id, got %v", fkErr)
	}

	// NextActionSeqNum starts at 1.
	seq, err := repo.NextActionSeqNum(ctx, run1ID)
	if err != nil || seq != 1 {
		t.Fatalf("expected NextActionSeqNum=1, got %d err=%v", seq, err)
	}

	// Insert mixed actions on run1:
	// #1 READ_ONLY EXECUTED
	// #2 REVERSIBLE EXECUTED
	// #3 IRREVERSIBLE BLOCKED (with error message)
	// #4 REVERSIBLE EXECUTED
	// #5 REVERSIBLE DRY_RUN (must NOT be rollback candidate)
	a1ID := mustUUID(t)
	a2ID := mustUUID(t)
	a3ID := mustUUID(t)
	a4ID := mustUUID(t)
	a5ID := mustUUID(t)

	for _, p := range []journalsqlc.CreateActionParams{
		{
			ID: a1ID, RunID: run1ID, SeqNum: 1, ToolName: "read_file", AdapterName: "filesystem",
			Classification: string(policy.ReadOnly), ArgumentsJson: []byte(`{"path":"a.txt"}`),
			Status: service.ActionStatusExecuted,
		},
		{
			ID: a2ID, RunID: run1ID, SeqNum: 2, ToolName: "write_file", AdapterName: "filesystem",
			Classification: string(policy.Reversible), ArgumentsJson: []byte(`{"path":"a.txt"}`),
			BeforeStateJson: []byte(`{"existed":false}`), AfterStateJson: []byte(`{"ok":true}`),
			InversePlanJson: []byte(`{"op":"delete","path":"a.txt"}`),
			Status:          service.ActionStatusExecuted,
		},
		{
			ID: a3ID, RunID: run1ID, SeqNum: 3, ToolName: "send_email", AdapterName: "generic",
			Classification: string(policy.Irreversible), ArgumentsJson: []byte(`{"to":"x@y.com"}`),
			Status: service.ActionStatusBlocked, ErrorMessage: null.StringFrom("blocked by default"),
		},
		{
			ID: a4ID, RunID: run1ID, SeqNum: 4, ToolName: "write_file", AdapterName: "filesystem",
			Classification: string(policy.Reversible), ArgumentsJson: []byte(`{"path":"b.txt"}`),
			BeforeStateJson: []byte(`{"existed":true}`), InversePlanJson: []byte(`{"op":"restore","path":"b.txt"}`),
			Status: service.ActionStatusExecuted,
		},
		{
			ID: a5ID, RunID: run1ID, SeqNum: 5, ToolName: "write_file", AdapterName: "filesystem",
			Classification: string(policy.Reversible), ArgumentsJson: []byte(`{"path":"c.txt"}`),
			Status: service.ActionStatusDryRun,
		},
	} {
		if _, err := repo.CreateAction(ctx, p); err != nil {
			t.Fatalf("CreateAction seq %d: %v", p.SeqNum, err)
		}
	}

	// Duplicate (run_id, seq_num) -> db.IsUniqueViolation.
	_, dupErr := repo.CreateAction(ctx, journalsqlc.CreateActionParams{
		ID: mustUUID(t), RunID: run1ID, SeqNum: 2, ToolName: "write_file", AdapterName: "filesystem",
		Classification: string(policy.Reversible), ArgumentsJson: []byte(`{}`), Status: service.ActionStatusExecuted,
	})
	if !db.IsUniqueViolation(dupErr) {
		t.Fatalf("expected db.IsUniqueViolation for duplicate (run_id, seq_num), got %v", dupErr)
	}

	seq, err = repo.NextActionSeqNum(ctx, run1ID)
	if err != nil || seq != 6 {
		t.Fatalf("expected NextActionSeqNum=6, got %d err=%v", seq, err)
	}

	// ListActionsByRun ascending order & null fields.
	actions, err := repo.ListActionsByRun(ctx, run1ID)
	if err != nil || len(actions) != 5 {
		t.Fatalf("ListActionsByRun: len=%d err=%v", len(actions), err)
	}
	if actions[0].SeqNum != 1 || actions[0].BeforeStateJson != nil || actions[0].RolledBackAt.Valid {
		t.Fatalf("unexpected action[0]: %+v", actions[0])
	}
	if actions[2].SeqNum != 3 || !actions[2].ErrorMessage.Valid || actions[2].ErrorMessage.String != "blocked by default" {
		t.Fatalf("unexpected action[2]: %+v", actions[2])
	}

	// Rollback candidates: must be [#4, #2] descending (excludes READ_ONLY, BLOCKED, DRY_RUN).
	cands, err := repo.ListRollbackCandidates(ctx, run1ID)
	if err != nil || len(cands) != 2 || cands[0].SeqNum != 4 || cands[1].SeqNum != 2 {
		t.Fatalf("unexpected ListRollbackCandidates: %+v err=%v", cands, err)
	}

	// ListRollbackCandidatesAfterSeq(2) -> only [#4].
	afterCands, err := repo.ListRollbackCandidatesAfterSeq(ctx, journalsqlc.ListRollbackCandidatesAfterSeqParams{
		RunID:  run1ID,
		SeqNum: 2,
	})
	if err != nil || len(afterCands) != 1 || afterCands[0].SeqNum != 4 {
		t.Fatalf("unexpected ListRollbackCandidatesAfterSeq(2): %+v err=%v", afterCands, err)
	}

	// MarkActionRollbackFailed -> still a rollback candidate! Then MarkActionRolledBack clears error_message & sets rolled_back_at.
	failedAct, err := repo.MarkActionRollbackFailed(ctx, journalsqlc.MarkActionRollbackFailedParams{
		ID:           a4ID,
		ErrorMessage: null.StringFrom("temporary io error"),
	})
	if err != nil || failedAct.Status != service.ActionStatusRollbackFailed || !failedAct.ErrorMessage.Valid {
		t.Fatalf("unexpected MarkActionRollbackFailed: %+v err=%v", failedAct, err)
	}

	candsAfterFail, err := repo.ListRollbackCandidates(ctx, run1ID)
	if err != nil || len(candsAfterFail) != 2 || candsAfterFail[0].SeqNum != 4 {
		t.Fatalf("expected ROLLBACK_FAILED action to remain rollback candidate, got %+v err=%v", candsAfterFail, err)
	}

	rolledBackAct, err := repo.MarkActionRolledBack(ctx, a4ID)
	if err != nil {
		t.Fatalf("MarkActionRolledBack: %v", err)
	}
	if rolledBackAct.Status != service.ActionStatusRolledBack || rolledBackAct.ErrorMessage.Valid || !rolledBackAct.RolledBackAt.Valid {
		t.Fatalf("expected ROLLED_BACK with NULL error_message and valid rolled_back_at, got %+v", rolledBackAct)
	}

	// ListRunsWithCounts: run2 first (newest), then run1 with exact aggregate counts; pagination works.
	runs, err := repo.ListRunsWithCounts(ctx, journalsqlc.ListRunsWithCountsParams{
		TenantID: tenantA,
		Limit:    10,
		Offset:   0,
	})
	if err != nil || len(runs) != 2 {
		t.Fatalf("ListRunsWithCounts: len=%d err=%v", len(runs), err)
	}
	if runs[0].ID != run2ID || runs[1].ID != run1ID {
		t.Fatalf("expected run2 before run1 (created_at DESC), got [%s, %s]", runs[0].ID, runs[1].ID)
	}
	if runs[1].TotalActions != 5 || runs[1].ReversibleActions != 3 || runs[1].BlockedActions != 1 || runs[1].RolledBackActions != 1 {
		t.Fatalf("unexpected run1 counts: %+v", runs[1])
	}

	paged, err := repo.ListRunsWithCounts(ctx, journalsqlc.ListRunsWithCountsParams{
		TenantID: tenantA,
		Limit:    1,
		Offset:   1,
	})
	if err != nil || len(paged) != 1 || paged[0].ID != run1ID {
		t.Fatalf("unexpected paginated runs: %+v err=%v", paged, err)
	}

	// GetDashboardStats with multiple ACTIVE runs and multiple actions on one run (checks COUNT(DISTINCT r.id) FILTER!).
	stats, err := repo.GetDashboardStats(ctx, tenantA)
	if err != nil {
		t.Fatalf("GetDashboardStats: %v", err)
	}
	if stats.ActiveRuns != 2 || stats.BlockedActions != 1 || stats.ReversibleWrites != 3 || stats.RolledBackActions != 1 {
		t.Fatalf("unexpected dashboard stats: %+v", stats)
	}

	// Mark run1 completed -> ActiveRuns drops to 1.
	if _, err := repo.UpdateRunStatus(ctx, journalsqlc.UpdateRunStatusParams{
		ID:       run1ID,
		Status:   service.RunStatusCompleted,
		TenantID: tenantA,
	}); err != nil {
		t.Fatalf("UpdateRunStatus: %v", err)
	}
	stats, err = repo.GetDashboardStats(ctx, tenantA)
	if err != nil || stats.ActiveRuns != 1 {
		t.Fatalf("expected ActiveRuns=1 after completing run1, got %+v err=%v", stats, err)
	}

	// Verify ON DELETE CASCADE actually removes actions when a run is deleted
	// (proving PRAGMA foreign_keys=ON is active on the store connection).
	fileDBPath := filepath.Join(t.TempDir(), "cascade.db")
	fileStore, err := sqlite.Open(ctx, fileDBPath)
	if err != nil {
		t.Fatalf("Open cascade.db: %v", err)
	}
	fileJournal := fileStore.JournalRepository()
	cRunID := mustUUID(t)
	if _, err := fileJournal.CreateRun(ctx, journalsqlc.CreateRunParams{
		ID: cRunID, TenantID: tenantA, ClientName: "c", TargetCommand: "t", Status: service.RunStatusActive,
	}); err != nil {
		_ = fileStore.Close()
		t.Fatalf("CreateRun cascade: %v", err)
	}
	if _, err := fileJournal.CreateAction(ctx, journalsqlc.CreateActionParams{
		ID: mustUUID(t), RunID: cRunID, SeqNum: 1, ToolName: "write_file", AdapterName: "filesystem",
		Classification: string(policy.Reversible), ArgumentsJson: []byte(`{}`), Status: service.ActionStatusExecuted,
	}); err != nil {
		_ = fileStore.Close()
		t.Fatalf("CreateAction cascade: %v", err)
	}
	_ = fileStore.Close()

	rawCascade, err := sql.Open("sqlite", fileDBPath+"?_foreign_keys=on")
	if err != nil {
		t.Fatalf("raw open cascade: %v", err)
	}
	defer func() { _ = rawCascade.Close() }()
	if _, err := rawCascade.ExecContext(ctx, `DELETE FROM runs WHERE id = ?`, cRunID.String()); err != nil {
		t.Fatalf("delete run: %v", err)
	}
	var remaining int
	if err := rawCascade.QueryRowContext(ctx, `SELECT COUNT(*) FROM actions WHERE run_id = ?`, cRunID.String()).Scan(&remaining); err != nil {
		t.Fatalf("count cascaded actions: %v", err)
	}
	if remaining != 0 {
		t.Fatalf("expected ON DELETE CASCADE to remove actions, found %d", remaining)
	}
}

func TestAdvisoryLocksConcurrencyAndCrossHandle(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "locks.db")

	store1, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open store1: %v", err)
	}
	defer func() { _ = store1.Close() }()

	store2, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open store2: %v", err)
	}
	defer func() { _ = store2.Close() }()

	const lockKey int64 = 424242

	// Store1 acquires lock.
	lockCtx, cancelLockCtx := context.WithCancel(ctx)
	unlock1, locked, err := store1.TryAdvisoryLock(lockCtx, lockKey)
	if err != nil || !locked || unlock1 == nil {
		t.Fatalf("store1 TryAdvisoryLock: locked=%v err=%v", locked, err)
	}

	// Intra-process contention on store1 -> (nil, false, nil).
	if u, ok, lockErr := store1.TryAdvisoryLock(ctx, lockKey); lockErr != nil || ok || u != nil {
		t.Fatalf("expected intra-process lock busy, got ok=%v err=%v", ok, lockErr)
	}

	// Cross-process/handle contention on store2 -> (nil, false, nil).
	if u, ok, lockErr := store2.TryAdvisoryLock(ctx, lockKey); lockErr != nil || ok || u != nil {
		t.Fatalf("expected cross-handle lock busy, got ok=%v err=%v", ok, lockErr)
	}

	// Unlock must still succeed even after parent ctx is canceled, and calling unlock twice must be idempotent.
	cancelLockCtx()
	if err := unlock1(); err != nil {
		t.Fatalf("unlock1 after ctx cancel: %v", err)
	}
	if err := unlock1(); err != nil {
		t.Fatalf("second unlock1: %v", err)
	}

	// Now store2 can acquire the lock.
	unlock2, locked, err := store2.TryAdvisoryLock(ctx, lockKey)
	if err != nil || !locked {
		t.Fatalf("store2 TryAdvisoryLock after store1 unlock: locked=%v err=%v", locked, err)
	}

	// Simulate expired lease from a crashed process by backdating expires_at directly via raw SQLite handle.
	rawDB, err := sql.Open("sqlite", dbPath+"?_busy_timeout=5000")
	if err != nil {
		t.Fatalf("raw open: %v", err)
	}
	defer func() { _ = rawDB.Close() }()

	expiredKey := int64(999999)
	if _, err := rawDB.ExecContext(
		ctx,
		`INSERT INTO advisory_locks (lock_key, owner_id, acquired_at, expires_at) VALUES (?, 'dead-proc', '2020-01-01T00:00:00.000000000Z', '2020-01-01T00:00:30.000000000Z')`,
		expiredKey,
	); err != nil {
		t.Fatalf("insert expired lock: %v", err)
	}

	unlockExpired, lockedExpired, err := store1.TryAdvisoryLock(ctx, expiredKey)
	if err != nil || !lockedExpired {
		t.Fatalf("expected takeover of expired advisory lock, got locked=%v err=%v", lockedExpired, err)
	}
	if err := unlockExpired(); err != nil {
		t.Fatalf("unlockExpired: %v", err)
	}

	// Closing store2 while lockKey is still held must not deadlock or race with renewal goroutine.
	if err := store2.Close(); err != nil {
		t.Fatalf("store2.Close with active lock: %v", err)
	}

	// TryAdvisoryLock on closed store must fail cleanly.
	if _, ok, lockErr := store2.TryAdvisoryLock(ctx, 12345); lockErr == nil || ok {
		t.Fatalf("expected error on closed store TryAdvisoryLock, got ok=%v err=%v", ok, lockErr)
	}
	// Calling unlock2 after Close should not panic (may return closed-db error).
	_ = unlock2()
}

func TestServiceIntegrationWithSQLite(t *testing.T) {
	ctx := context.Background()
	workDir := t.TempDir()
	dbPath := filepath.Join(workDir, "service.db")

	store, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = store.Close() }()

	cfg := policy.Config{
		DefaultClassification: policy.Irreversible,
		Rules: []policy.Rule{
			{Pattern: "read_file", Classification: policy.ReadOnly},
			{Pattern: "write_file", Classification: policy.Reversible},
		},
		Filesystem: policy.FilesystemConfig{
			Enabled:      true,
			AllowedRoots: []string{workDir},
			ToolPatterns: []string{"write_file", "read_file"},
		},
	}
	engine, err := policy.New(cfg)
	if err != nil {
		t.Fatalf("policy.New: %v", err)
	}

	registry := adapter.NewRegistry(adapter.NewFilesystem(cfg.Filesystem), adapter.NewGeneric())
	policySvc := service.NewPolicyService(store.PolicyRepository(), engine, registry)
	journalSvc := service.NewJournalService(store.JournalRepository(), policySvc, registry)

	tenantID := mustUUID(t).String()

	// Save policy via PolicyService and confirm ActiveEngine reads it back.
	rawCfg, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal cfg: %v", err)
	}
	saved, err := policySvc.UpdatePolicy(ctx, service.UpdatePolicyRequest{
		TenantID:   tenantID,
		ConfigJSON: rawCfg,
	})
	if err != nil || saved.Version != 1 {
		t.Fatalf("UpdatePolicy: v=%d err=%v", saved.Version, err)
	}

	// Start run, intercept write_file (create) + write_file (overwrite) + blocked tool, then rollback.
	run, err := journalSvc.StartRun(ctx, service.StartRunRequest{
		TenantID:      tenantID,
		ClientName:    "test-client",
		TargetCommand: "fake-fs",
	})
	if err != nil {
		t.Fatalf("StartRun: %v", err)
	}

	targetFile := filepath.Join(workDir, "notes.txt")
	if err := os.WriteFile(targetFile, []byte("v0"), 0o600); err != nil {
		t.Fatalf("write initial file: %v", err)
	}

	args1, _ := json.Marshal(map[string]any{"path": targetFile, "content": "v1"})
	res1, err := journalSvc.InterceptCall(ctx, service.InterceptRequest{
		TenantID:  tenantID,
		RunID:     run.ID,
		ToolName:  "write_file",
		Arguments: args1,
	}, func(_ context.Context) (json.RawMessage, error) {
		if writeErr := os.WriteFile(targetFile, []byte("v1"), 0o600); writeErr != nil {
			return nil, writeErr
		}
		return json.RawMessage(`{"ok":true}`), nil
	})
	if err != nil || res1.Blocked || res1.Action.SeqNum != 1 {
		t.Fatalf("InterceptCall 1: %+v err=%v", res1, err)
	}

	args2, _ := json.Marshal(map[string]any{"path": targetFile, "content": "v2"})
	res2, err := journalSvc.InterceptCall(ctx, service.InterceptRequest{
		TenantID:  tenantID,
		RunID:     run.ID,
		ToolName:  "write_file",
		Arguments: args2,
	}, func(_ context.Context) (json.RawMessage, error) {
		if writeErr := os.WriteFile(targetFile, []byte("v2"), 0o600); writeErr != nil {
			return nil, writeErr
		}
		return json.RawMessage(`{"ok":true}`), nil
	})
	if err != nil || res2.Blocked || res2.Action.SeqNum != 2 {
		t.Fatalf("InterceptCall 2: %+v err=%v", res2, err)
	}

	// Partial rollback to seq 1 -> file should revert from v2 back to v1.
	rb1, err := journalSvc.RollbackToSeq(ctx, tenantID, run.ID, 1)
	if err != nil || rb1.RolledBackCount != 1 {
		t.Fatalf("RollbackToSeq(1): %+v err=%v", rb1, err)
	}
	data, err := os.ReadFile(targetFile)
	if err != nil || string(data) != "v1" {
		t.Fatalf("expected file content v1 after partial rollback, got %q err=%v", string(data), err)
	}

	// Full rollback -> remaining seq 1 reverts v1 back to v0.
	rb2, err := journalSvc.RollbackRun(ctx, tenantID, run.ID)
	if err != nil || rb2.RolledBackCount != 1 || rb2.RunStatus != service.RunStatusRolledBack {
		t.Fatalf("RollbackRun: %+v err=%v", rb2, err)
	}
	data, err = os.ReadFile(targetFile)
	if err != nil || string(data) != "v0" {
		t.Fatalf("expected file content v0 after full rollback, got %q err=%v", string(data), err)
	}
}

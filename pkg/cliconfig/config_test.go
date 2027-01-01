package cliconfig_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/firstaxel/monitoring/pkg/cliconfig"
)

func TestSaveLoadDeleteAtomicAndPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested", "agent-undo")
	path := filepath.Join(dir, "config.json")

	// Missing file returns zero Config, found=false, nil error.
	got, found, err := cliconfig.LoadFrom(path)
	if err != nil || found || got != (cliconfig.Config{}) {
		t.Fatalf("LoadFrom missing: got=%+v found=%v err=%v", got, found, err)
	}

	// Deleting missing file returns (false, nil).
	deleted, err := cliconfig.DeleteFile(path)
	if err != nil || deleted {
		t.Fatalf("DeleteFile missing: deleted=%v err=%v", deleted, err)
	}

	fixedTime := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	input := cliconfig.Config{
		ServerURL: "  https://app.example.com/  ",
		OrgID:     "  org-123  ",
		APIKey:    "  au_live_12345678secretvalue  ",
		UpdatedAt: fixedTime,
	}

	if err := cliconfig.SaveTo(path, input); err != nil {
		t.Fatalf("SaveTo: %v", err)
	}

	if runtime.GOOS != "windows" {
		dirInfo, statErr := os.Stat(dir)
		if statErr != nil {
			t.Fatalf("stat config dir: %v", statErr)
		}
		if perm := dirInfo.Mode().Perm(); perm != 0o700 {
			t.Fatalf("expected dir mode 0700, got %04o", perm)
		}

		fileInfo, statErr := os.Stat(path)
		if statErr != nil {
			t.Fatalf("stat config file: %v", statErr)
		}
		if perm := fileInfo.Mode().Perm(); perm != 0o600 {
			t.Fatalf("expected file mode 0600, got %04o", perm)
		}
	}

	// No temp files left behind.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "config.json" {
		t.Fatalf("unexpected files in config dir: %+v", entries)
	}

	loaded, found, err := cliconfig.LoadFrom(path)
	if err != nil || !found {
		t.Fatalf("LoadFrom saved: found=%v err=%v", found, err)
	}
	if loaded.ServerURL != "https://app.example.com" {
		t.Fatalf("expected trimmed ServerURL, got %q", loaded.ServerURL)
	}
	if loaded.OrgID != "org-123" {
		t.Fatalf("expected trimmed OrgID, got %q", loaded.OrgID)
	}
	if loaded.APIKey != "au_live_12345678secretvalue" {
		t.Fatalf("expected trimmed APIKey, got %q", loaded.APIKey)
	}
	if loaded.KeyPrefix != "au_live_12345678" {
		t.Fatalf("expected derived KeyPrefix %q, got %q", "au_live_12345678", loaded.KeyPrefix)
	}
	if !loaded.UpdatedAt.Equal(fixedTime) {
		t.Fatalf("expected UpdatedAt %v, got %v", fixedTime, loaded.UpdatedAt)
	}

	// Overwrite existing file atomically with new credentials.
	if err := cliconfig.SaveTo(path, cliconfig.Config{
		ServerURL: "https://other.example.com",
		APIKey:    "au_live_abcdefghnewsecret",
	}); err != nil {
		t.Fatalf("SaveTo overwrite: %v", err)
	}
	overwritten, found, err := cliconfig.LoadFrom(path)
	if err != nil || !found || overwritten.ServerURL != "https://other.example.com" || overwritten.UpdatedAt.IsZero() {
		t.Fatalf("unexpected overwritten config: %+v found=%v err=%v", overwritten, found, err)
	}

	// Delete removes the file and returns (true, nil).
	deleted, err = cliconfig.DeleteFile(path)
	if err != nil || !deleted {
		t.Fatalf("DeleteFile existing: deleted=%v err=%v", deleted, err)
	}
	if _, found, err := cliconfig.LoadFrom(path); err != nil || found {
		t.Fatalf("expected missing after delete, found=%v err=%v", found, err)
	}
}

func TestMaskKeyAndPathXDG(t *testing.T) {
	if got := cliconfig.MaskKey("", "au_live_12345678supersecret"); strings.Contains(got, "supersecret") || got != "au_live_12345678..." {
		t.Fatalf("unexpected MaskKey output: %q", got)
	}
	if got := cliconfig.MaskKey("custom_pref", "au_live_12345678supersecret"); got != "custom_pref..." {
		t.Fatalf("unexpected MaskKey with explicit prefix: %q", got)
	}
	if got := cliconfig.MaskKey("", "opaque-token"); got != "***" {
		t.Fatalf("expected masked opaque token, got %q", got)
	}
	if got := cliconfig.MaskKey("", ""); got != "(none)" {
		t.Fatalf("expected (none), got %q", got)
	}

	xdgDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdgDir)
	gotPath, err := cliconfig.Path()
	if err != nil {
		t.Fatalf("Path: %v", err)
	}
	wantPath := filepath.Join(xdgDir, "agent-undo", "config.json")
	if gotPath != wantPath {
		t.Fatalf("Path() = %q, want %q", gotPath, wantPath)
	}
}

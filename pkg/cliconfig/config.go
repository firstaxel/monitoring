// Package cliconfig persists developer CLI remote server credentials under
// ~/.config/agent-undo/config.json (or $XDG_CONFIG_HOME/agent-undo/config.json)
// with owner-only permissions and atomic temp-file replacement.
package cliconfig

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	configDirName  = "agent-undo"
	configFileName = "config.json"
	apiKeyLivePref = "au_live_"
	prefixRandLen  = 8
	dirPerm        = 0o700
	filePerm       = 0o600
)

// Config holds saved remote server credentials for the agent-undo CLI.
type Config struct {
	ServerURL string    `json:"server_url"`
	OrgID     string    `json:"org_id,omitempty"`
	APIKey    string    `json:"api_key"`
	KeyPrefix string    `json:"key_prefix,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Path returns the default credentials file path, honoring $XDG_CONFIG_HOME
// when set and otherwise falling back to ~/.config/agent-undo/config.json.
func Path() (string, error) {
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, configDirName, configFileName), nil
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("cliconfig: resolve home directory: %w", err)
	}

	return filepath.Join(home, ".config", configDirName, configFileName), nil
}

// Load reads credentials from Path(). When the file does not exist, it returns
// (Config{}, false, nil).
func Load() (Config, bool, error) {
	path, err := Path()
	if err != nil {
		return Config{}, false, err
	}

	return LoadFrom(path)
}

// LoadFrom reads credentials from path. When the file does not exist, it
// returns (Config{}, false, nil).
func LoadFrom(path string) (Config, bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Config{}, false, nil
		}

		return Config{}, false, fmt.Errorf("cliconfig: read %q: %w", path, err)
	}

	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, false, fmt.Errorf("cliconfig: parse %q: %w", path, err)
	}

	cfg.ServerURL = strings.TrimRight(strings.TrimSpace(cfg.ServerURL), "/")
	cfg.OrgID = strings.TrimSpace(cfg.OrgID)
	cfg.APIKey = strings.TrimSpace(cfg.APIKey)
	cfg.KeyPrefix = strings.TrimSpace(cfg.KeyPrefix)

	return cfg, true, nil
}

// Save atomically persists cfg to Path() with 0700 directory and 0600 file
// permissions.
func Save(cfg Config) error {
	path, err := Path()
	if err != nil {
		return err
	}

	return SaveTo(path, cfg)
}

// SaveTo atomically persists cfg to path with 0700 directory and 0600 file
// permissions by writing to a temp file in the same directory, chmodding,
// syncing, and renaming into place.
func SaveTo(path string, cfg Config) error {
	cfg.ServerURL = strings.TrimRight(strings.TrimSpace(cfg.ServerURL), "/")
	cfg.OrgID = strings.TrimSpace(cfg.OrgID)
	cfg.APIKey = strings.TrimSpace(cfg.APIKey)
	cfg.KeyPrefix = strings.TrimSpace(cfg.KeyPrefix)
	if cfg.KeyPrefix == "" {
		cfg.KeyPrefix = DeriveKeyPrefix(cfg.APIKey)
	}
	if cfg.UpdatedAt.IsZero() {
		cfg.UpdatedAt = time.Now().UTC()
	} else {
		cfg.UpdatedAt = cfg.UpdatedAt.UTC()
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return fmt.Errorf("cliconfig: create config directory %q: %w", dir, err)
	}
	if err := os.Chmod(dir, dirPerm); err != nil {
		return fmt.Errorf("cliconfig: chmod config directory %q: %w", dir, err)
	}

	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("cliconfig: marshal config: %w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".config-*.tmp")
	if err != nil {
		return fmt.Errorf("cliconfig: create temp config file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(filePerm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("cliconfig: chmod temp config file: %w", err)
	}

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("cliconfig: write temp config file: %w", err)
	}

	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("cliconfig: sync temp config file: %w", err)
	}

	if err := tmp.Close(); err != nil {
		return fmt.Errorf("cliconfig: close temp config file: %w", err)
	}

	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("cliconfig: replace config file %q: %w", path, err)
	}
	cleanup = false

	return nil
}

// Delete removes Path(), returning (false, nil) when no credentials file
// exists.
func Delete() (bool, error) {
	path, err := Path()
	if err != nil {
		return false, err
	}

	return DeleteFile(path)
}

// DeleteFile removes path, returning (false, nil) when the file does not exist.
func DeleteFile(path string) (bool, error) {
	if err := os.Remove(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}

		return false, fmt.Errorf("cliconfig: remove %q: %w", path, err)
	}

	return true, nil
}

// DeriveKeyPrefix returns the non-secret prefix of an au_live_... API key for
// display without exposing the secret suffix.
func DeriveKeyPrefix(apiKey string) string {
	trimmed := strings.TrimSpace(apiKey)
	if !strings.HasPrefix(trimmed, apiKeyLivePref) {
		return ""
	}

	maxLen := len(apiKeyLivePref) + prefixRandLen
	if len(trimmed) <= maxLen {
		return apiKeyLivePref
	}

	return trimmed[:maxLen]
}

// MaskKey returns a display-safe masked representation of an API key, never
// returning the full plaintext secret.
func MaskKey(keyPrefix, apiKey string) string {
	if prefix := strings.TrimSpace(keyPrefix); prefix != "" {
		return prefix + "..."
	}

	if prefix := DeriveKeyPrefix(apiKey); prefix != "" {
		return prefix + "..."
	}

	if strings.TrimSpace(apiKey) != "" {
		return "***"
	}

	return "(none)"
}

package adapter

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/firstaxel/monitoring/pkg/policy"
)

const (
	filesystemAdapterName   = "filesystem"
	defaultMaxSnapshotBytes = int64(1 << 20) // 1 MiB
	defaultFileMode         = fs.FileMode(0o644)
	maxSymlinkDepth         = 40

	fsActionRestoreFile = "restore_file"
	fsActionRemoveFile  = "remove_file"
	fsActionRestoreMove = "restore_move"
)

var (
	builtinFilesystemTools = map[string]struct{}{
		"write_file":  {},
		"edit_file":   {},
		"create_file": {},
		"delete_file": {},
		"move_file":   {},
	}

	singlePathKeys = []string{
		"path",
		"file_path",
		"filepath",
		"filename",
	}

	movePathKeyPairs = [][2]string{
		{"source", "destination"},
		{"src", "dst"},
		{"from", "to"},
		{"old_path", "new_path"},
		{"source_path", "destination_path"},
	}
)

// Filesystem is a connector adapter that snapshots local files within
// configured allowed roots and restores them atomically on rollback.
type Filesystem struct {
	enabled          bool
	allowedRoots     []string
	maxSnapshotBytes int64
	toolPatterns     []string
}

var (
	_ ConnectorAdapter = (*Filesystem)(nil)
	_ Describer        = (*Filesystem)(nil)
	_ Toggleable       = (*Filesystem)(nil)
)

type fileSnapshot struct {
	Path          string `json:"path"`
	Existed       bool   `json:"existed"`
	Mode          uint32 `json:"mode,omitempty"`
	ContentBase64 string `json:"content_base64,omitempty"`
}

type moveSnapshot struct {
	Operation   string       `json:"operation"`
	Source      fileSnapshot `json:"source"`
	Destination fileSnapshot `json:"destination"`
}

type fsInversePlan struct {
	Adapter     string        `json:"adapter"`
	Action      string        `json:"action"`
	File        *fileSnapshot `json:"file,omitempty"`
	Source      *fileSnapshot `json:"source,omitempty"`
	Destination *fileSnapshot `json:"destination,omitempty"`
}

type fsTargets struct {
	isMove      bool
	path        string
	source      string
	destination string
}

// NewFilesystem constructs a Filesystem adapter from cfg. When
// cfg.MaxSnapshotBytes is less than or equal to zero, it defaults to 1 MiB.
func NewFilesystem(cfg policy.FilesystemConfig) *Filesystem {
	maxBytes := cfg.MaxSnapshotBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxSnapshotBytes
	}

	return &Filesystem{
		enabled:          cfg.Enabled,
		allowedRoots:     slices.Clone(cfg.AllowedRoots),
		maxSnapshotBytes: maxBytes,
		toolPatterns:     slices.Clone(cfg.ToolPatterns),
	}
}

// Name returns the adapter identifier.
func (*Filesystem) Name() string {
	return filesystemAdapterName
}

// Description returns a human-readable summary of the adapter.
func (*Filesystem) Description() string {
	return "Snapshots and atomically restores local files within configured allowed_roots"
}

// Enabled reports whether the filesystem adapter is enabled.
func (f *Filesystem) Enabled() bool {
	return f.enabled
}

// CanHandle reports whether toolName is a built-in filesystem tool or matches a
// configured tool pattern while the adapter is enabled.
func (f *Filesystem) CanHandle(toolName string, _ json.RawMessage) bool {
	if !f.enabled {
		return false
	}

	normalized := strings.ToLower(strings.TrimSpace(toolName))
	if _, ok := builtinFilesystemTools[normalized]; ok {
		return true
	}

	for _, pattern := range f.toolPatterns {
		if matched, err := path.Match(pattern, toolName); err == nil && matched {
			return true
		}
	}

	return false
}

// CaptureBeforeState validates the target path(s) against AllowedRoots and
// snapshots existing file metadata and contents before tool execution.
func (f *Filesystem) CaptureBeforeState(ctx context.Context, toolName string, args json.RawMessage) (json.RawMessage, error) {
	return f.captureState(ctx, toolName, args)
}

// CaptureAfterState validates the target path(s) against AllowedRoots and
// snapshots file metadata and contents after tool execution.
func (f *Filesystem) CaptureAfterState(ctx context.Context, toolName string, args json.RawMessage, _ json.RawMessage) (json.RawMessage, error) {
	return f.captureState(ctx, toolName, args)
}

// BuildInversePlan constructs a rollback plan from the captured beforeState.
func (*Filesystem) BuildInversePlan(_ string, _ json.RawMessage, beforeState json.RawMessage, _ json.RawMessage) (json.RawMessage, error) {
	if len(beforeState) == 0 {
		return nil, errors.New("filesystem adapter: before_state is required to build inverse plan")
	}

	var moveSnap moveSnapshot
	if err := json.Unmarshal(beforeState, &moveSnap); err == nil && moveSnap.Operation == "move" {
		if moveSnap.Source.Path == "" || moveSnap.Destination.Path == "" {
			return nil, errors.New("filesystem adapter: move before_state missing source or destination path")
		}
		plan := fsInversePlan{
			Adapter:     filesystemAdapterName,
			Action:      fsActionRestoreMove,
			Source:      &moveSnap.Source,
			Destination: &moveSnap.Destination,
		}
		return marshalPlan(plan)
	}

	var snap fileSnapshot
	if err := json.Unmarshal(beforeState, &snap); err != nil {
		return nil, fmt.Errorf("filesystem adapter: decode before_state: %w", err)
	}
	if snap.Path == "" {
		return nil, errors.New("filesystem adapter: before_state missing path")
	}

	action := fsActionRemoveFile
	if snap.Existed {
		action = fsActionRestoreFile
	}

	plan := fsInversePlan{
		Adapter: filesystemAdapterName,
		Action:  action,
		File:    &snap,
	}
	return marshalPlan(plan)
}

// ExecuteRollback replays inversePlan to restore overwritten/deleted files,
// remove newly created files, or undo file moves within AllowedRoots.
func (f *Filesystem) ExecuteRollback(ctx context.Context, inversePlan json.RawMessage) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(inversePlan) == 0 {
		return errors.New("filesystem adapter: inverse_plan is empty")
	}

	var plan fsInversePlan
	if err := json.Unmarshal(inversePlan, &plan); err != nil {
		return fmt.Errorf("filesystem adapter: decode inverse_plan: %w", err)
	}

	switch plan.Action {
	case fsActionRestoreFile:
		if plan.File == nil {
			return errors.New("filesystem adapter: restore_file plan missing file snapshot")
		}
		resolved, err := f.validatePath(plan.File.Path)
		if err != nil {
			return err
		}
		return restoreFileFromSnapshot(resolved, *plan.File)

	case fsActionRemoveFile:
		if plan.File == nil {
			return errors.New("filesystem adapter: remove_file plan missing file snapshot")
		}
		resolved, err := f.validatePath(plan.File.Path)
		if err != nil {
			return err
		}
		return removeFileIfExists(resolved)

	case fsActionRestoreMove:
		if plan.Source == nil || plan.Destination == nil {
			return errors.New("filesystem adapter: restore_move plan missing source or destination snapshot")
		}
		srcResolved, err := f.validatePath(plan.Source.Path)
		if err != nil {
			return err
		}
		dstResolved, err := f.validatePath(plan.Destination.Path)
		if err != nil {
			return err
		}

		// Handle self-move by restoring or removing the single path once.
		if srcResolved == dstResolved {
			if plan.Source.Existed {
				return restoreFileFromSnapshot(srcResolved, *plan.Source)
			}
			return removeFileIfExists(srcResolved)
		}

		// Restore source first so a crash midway never loses the original file.
		if plan.Source.Existed {
			if err := restoreFileFromSnapshot(srcResolved, *plan.Source); err != nil {
				return fmt.Errorf("filesystem adapter: restore move source: %w", err)
			}
		} else {
			if err := removeFileIfExists(srcResolved); err != nil {
				return fmt.Errorf("filesystem adapter: clean move source: %w", err)
			}
		}

		// Restore or clean up destination.
		if plan.Destination.Existed {
			if err := restoreFileFromSnapshot(dstResolved, *plan.Destination); err != nil {
				return fmt.Errorf("filesystem adapter: restore move destination: %w", err)
			}
		} else {
			if err := removeFileIfExists(dstResolved); err != nil {
				return fmt.Errorf("filesystem adapter: remove move destination: %w", err)
			}
		}
		return nil

	default:
		return fmt.Errorf("filesystem adapter: unsupported rollback action %q", plan.Action)
	}
}

func (f *Filesystem) captureState(ctx context.Context, toolName string, args json.RawMessage) (json.RawMessage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	targets, err := extractTargets(toolName, args)
	if err != nil {
		return nil, err
	}

	if targets.isMove {
		srcResolved, err := f.validatePath(targets.source)
		if err != nil {
			return nil, fmt.Errorf("filesystem adapter: source path: %w", err)
		}
		dstResolved, err := f.validatePath(targets.destination)
		if err != nil {
			return nil, fmt.Errorf("filesystem adapter: destination path: %w", err)
		}

		srcSnap, err := f.snapshotFile(srcResolved)
		if err != nil {
			return nil, fmt.Errorf("filesystem adapter: snapshot source: %w", err)
		}
		dstSnap, err := f.snapshotFile(dstResolved)
		if err != nil {
			return nil, fmt.Errorf("filesystem adapter: snapshot destination: %w", err)
		}

		raw, err := json.Marshal(moveSnapshot{
			Operation:   "move",
			Source:      srcSnap,
			Destination: dstSnap,
		})
		if err != nil {
			return nil, fmt.Errorf("filesystem adapter: encode move snapshot: %w", err)
		}
		return raw, nil
	}

	resolved, err := f.validatePath(targets.path)
	if err != nil {
		return nil, err
	}

	snap, err := f.snapshotFile(resolved)
	if err != nil {
		return nil, err
	}

	raw, err := json.Marshal(snap)
	if err != nil {
		return nil, fmt.Errorf("filesystem adapter: encode file snapshot: %w", err)
	}
	return raw, nil
}

func (f *Filesystem) snapshotFile(resolvedPath string) (fileSnapshot, error) {
	info, err := os.Stat(resolvedPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fileSnapshot{
				Path:    resolvedPath,
				Existed: false,
			}, nil
		}
		return fileSnapshot{}, fmt.Errorf("filesystem adapter: stat %q: %w", resolvedPath, err)
	}

	if !info.Mode().IsRegular() {
		return fileSnapshot{}, fmt.Errorf("filesystem adapter: path %q is not a regular file", resolvedPath)
	}
	if info.Size() > f.maxSnapshotBytes {
		return fileSnapshot{}, fmt.Errorf(
			"filesystem adapter: file %q size %d exceeds max_snapshot_bytes %d",
			resolvedPath, info.Size(), f.maxSnapshotBytes,
		)
	}

	file, err := os.Open(resolvedPath)
	if err != nil {
		return fileSnapshot{}, fmt.Errorf("filesystem adapter: open %q: %w", resolvedPath, err)
	}
	defer func() { _ = file.Close() }()

	data, err := io.ReadAll(io.LimitReader(file, f.maxSnapshotBytes+1))
	if err != nil {
		return fileSnapshot{}, fmt.Errorf("filesystem adapter: read %q: %w", resolvedPath, err)
	}
	if int64(len(data)) > f.maxSnapshotBytes {
		return fileSnapshot{}, fmt.Errorf(
			"filesystem adapter: file %q size exceeds max_snapshot_bytes %d",
			resolvedPath, f.maxSnapshotBytes,
		)
	}

	return fileSnapshot{
		Path:          resolvedPath,
		Existed:       true,
		Mode:          uint32(info.Mode().Perm()),
		ContentBase64: base64.StdEncoding.EncodeToString(data),
	}, nil
}

func (f *Filesystem) validatePath(rawPath string) (string, error) {
	if len(f.allowedRoots) == 0 {
		return "", errors.New("filesystem adapter: no allowed_roots configured")
	}

	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return "", errors.New("filesystem adapter: path must not be empty")
	}

	resolvedTarget, err := resolvePathWithSymlinks(trimmed, 0)
	if err != nil {
		return "", fmt.Errorf("filesystem adapter: resolve path %q: %w", rawPath, err)
	}

	for _, root := range f.allowedRoots {
		if strings.TrimSpace(root) == "" {
			continue
		}
		resolvedRoot, err := resolvePathWithSymlinks(root, 0)
		if err != nil {
			continue
		}
		if isWithinRoot(resolvedRoot, resolvedTarget) {
			return resolvedTarget, nil
		}
	}

	return "", fmt.Errorf("filesystem adapter: path %q is outside allowed_roots", rawPath)
}

func isWithinRoot(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return false
	}
	return true
}

// resolvePathWithSymlinks resolves p to a clean absolute path, following
// symlinks on the target or its nearest existing ancestor (including dangling
// symlinks) so symlinks cannot escape AllowedRoots.
func resolvePathWithSymlinks(p string, depth int) (string, error) {
	if depth > maxSymlinkDepth {
		return "", errors.New("too many levels of symbolic links")
	}

	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	cur := filepath.Clean(abs)

	var tail []string
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			return joinResolved(resolved, tail), nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}

		// Distinguish a genuinely non-existent path from a dangling symlink.
		info, lstatErr := os.Lstat(cur)
		if lstatErr == nil && info.Mode()&os.ModeSymlink != 0 {
			linkTarget, readErr := os.Readlink(cur)
			if readErr != nil {
				return "", readErr
			}
			if !filepath.IsAbs(linkTarget) {
				resolvedParent, parentErr := filepath.EvalSymlinks(filepath.Dir(cur))
				if parentErr != nil {
					return "", parentErr
				}
				linkTarget = filepath.Join(resolvedParent, linkTarget)
			}
			resolvedLink, resolveErr := resolvePathWithSymlinks(linkTarget, depth+1)
			if resolveErr != nil {
				return "", resolveErr
			}
			return joinResolved(resolvedLink, tail), nil
		}
		if lstatErr != nil && !errors.Is(lstatErr, os.ErrNotExist) {
			return "", lstatErr
		}

		parent := filepath.Dir(cur)
		if parent == cur {
			return joinResolved(cur, tail), nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func joinResolved(base string, reversedTail []string) string {
	parts := make([]string, 0, len(reversedTail)+1)
	parts = append(parts, base)
	for i := len(reversedTail) - 1; i >= 0; i-- {
		parts = append(parts, reversedTail[i])
	}
	return filepath.Clean(filepath.Join(parts...))
}

func extractTargets(toolName string, args json.RawMessage) (fsTargets, error) {
	if len(args) == 0 {
		return fsTargets{}, errors.New("filesystem adapter: tool arguments are empty")
	}

	var obj map[string]any
	if err := json.Unmarshal(args, &obj); err != nil {
		return fsTargets{}, fmt.Errorf("filesystem adapter: decode tool arguments: %w", err)
	}

	if isMoveToolName(toolName) {
		src, dst, ok := extractMovePaths(obj)
		if !ok {
			return fsTargets{}, fmt.Errorf("filesystem adapter: tool %q missing source/destination path arguments", toolName)
		}
		return fsTargets{isMove: true, source: src, destination: dst}, nil
	}

	if p, ok := extractSinglePath(obj); ok {
		return fsTargets{path: p}, nil
	}

	if src, dst, ok := extractMovePaths(obj); ok {
		return fsTargets{isMove: true, source: src, destination: dst}, nil
	}

	return fsTargets{}, fmt.Errorf("filesystem adapter: tool %q missing path argument", toolName)
}

func isMoveToolName(toolName string) bool {
	lower := strings.ToLower(strings.TrimSpace(toolName))
	if lower == "move_file" {
		return true
	}
	for token := range strings.FieldsFuncSeq(lower, isToolNameSeparator) {
		if token == "move" || token == "rename" {
			return true
		}
	}
	return false
}

func isToolNameSeparator(r rune) bool {
	switch r {
	case '_', '-', '.', '/', ':':
		return true
	default:
		return false
	}
}

func extractSinglePath(obj map[string]any) (string, bool) {
	for _, key := range singlePathKeys {
		if v, ok := stringField(obj, key); ok {
			return v, true
		}
	}
	return "", false
}

func extractMovePaths(obj map[string]any) (string, string, bool) {
	for _, pair := range movePathKeyPairs {
		src, srcOK := stringField(obj, pair[0])
		dst, dstOK := stringField(obj, pair[1])
		if srcOK && dstOK {
			return src, dst, true
		}
	}
	return "", "", false
}

func stringField(obj map[string]any, key string) (string, bool) {
	raw, exists := obj[key]
	if !exists {
		return "", false
	}
	s, ok := raw.(string)
	if !ok || strings.TrimSpace(s) == "" {
		return "", false
	}
	return s, true
}

func marshalPlan(plan fsInversePlan) (json.RawMessage, error) {
	raw, err := json.Marshal(plan)
	if err != nil {
		return nil, fmt.Errorf("filesystem adapter: encode inverse plan: %w", err)
	}
	return raw, nil
}

func restoreFileFromSnapshot(resolvedPath string, snap fileSnapshot) error {
	data, err := base64.StdEncoding.DecodeString(snap.ContentBase64)
	if err != nil {
		return fmt.Errorf("filesystem adapter: decode snapshot content for %q: %w", resolvedPath, err)
	}

	mode := fs.FileMode(snap.Mode).Perm()
	if mode == 0 {
		mode = defaultFileMode
	}

	return writeFileAtomic(resolvedPath, data, mode)
}

func writeFileAtomic(targetPath string, data []byte, mode fs.FileMode) error {
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("filesystem adapter: create parent directory for %q: %w", targetPath, err)
	}

	tmp, err := os.CreateTemp(dir, ".undo-restore-*")
	if err != nil {
		return fmt.Errorf("filesystem adapter: create temp file in %q: %w", dir, err)
	}
	tmpPath := tmp.Name()
	closed := false
	renamed := false
	defer func() {
		if !closed {
			_ = tmp.Close()
		}
		if !renamed {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("filesystem adapter: write temp file for %q: %w", targetPath, err)
	}
	if err := tmp.Chmod(mode); err != nil {
		return fmt.Errorf("filesystem adapter: chmod temp file for %q: %w", targetPath, err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("filesystem adapter: sync temp file for %q: %w", targetPath, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("filesystem adapter: close temp file for %q: %w", targetPath, err)
	}
	closed = true

	if err := os.Rename(tmpPath, targetPath); err != nil {
		return fmt.Errorf("filesystem adapter: rename temp file to %q: %w", targetPath, err)
	}
	renamed = true
	return nil
}

func removeFileIfExists(targetPath string) error {
	err := os.Remove(targetPath)
	if err == nil || errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return fmt.Errorf("filesystem adapter: remove %q: %w", targetPath, err)
}

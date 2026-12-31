package service

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/firstaxel/monitoring/pkg/adapter"
	"github.com/firstaxel/monitoring/pkg/db"
	journalsqlc "github.com/firstaxel/monitoring/pkg/db/journal/sqlc"
	"github.com/firstaxel/monitoring/pkg/policy"
)

const (
	defaultListRunsLimit = 50
	maxListRunsLimit     = 200
	watchRunBufferSize   = 64
	defaultClientName    = "unknown"
)

// JournalRepository defines the journal_db data access methods required by
// JournalService. *journaldb.DB satisfies this interface.
type JournalRepository interface {
	journalsqlc.Querier
	InTx(ctx context.Context, fn func(journalsqlc.Querier) error) error
	TryAdvisoryLock(ctx context.Context, key int64) (unlock func() error, locked bool, err error)
}

// Run represents a monitored agent execution session with summary action counts.
type Run struct {
	ID                string
	TenantID          string
	ClientName        string
	TargetCommand     string
	DryRun            bool
	Status            string
	CreatedAt         time.Time
	TotalActions      int64
	ReversibleActions int64
	BlockedActions    int64
	RolledBackActions int64
}

// Action represents a single intercepted tool call within a run.
type Action struct {
	ID              string
	RunID           string
	SeqNum          int32
	ToolName        string
	AdapterName     string
	Classification  string
	ArgumentsJSON   json.RawMessage
	BeforeStateJSON json.RawMessage
	AfterStateJSON  json.RawMessage
	InversePlanJSON json.RawMessage
	Status          string
	ErrorMessage    *string
	CreatedAt       time.Time
	RolledBackAt    *time.Time
}

// StartRunRequest contains the inputs for creating a new monitored run.
type StartRunRequest struct {
	TenantID      string
	ClientName    string
	TargetCommand string
	DryRun        bool
}

// DashboardStats aggregates overview metrics for a tenant.
type DashboardStats struct {
	ActiveRuns        int64
	BlockedActions    int64
	ReversibleWrites  int64
	RolledBackActions int64
}

// RunEvent is a live notification emitted to WatchRun subscribers when an
// action is recorded/updated or a run changes state. Exactly one of Action or
// Run is non-nil.
type RunEvent struct {
	Action     *Action
	Run        *Run
	OccurredAt time.Time
}

// JournalService owns run lifecycle, action interception, rollback execution,
// live WatchRun subscriptions, and journal queries backed exclusively by
// journal_db.
type JournalService struct {
	repo     JournalRepository
	policies PolicyProvider
	adapters *adapter.Registry

	subMu       sync.RWMutex
	subscribers map[string]map[chan RunEvent]struct{}
}

// NewJournalService creates a JournalService backed by repo, policies, and adapters.
func NewJournalService(repo JournalRepository, policies PolicyProvider, adapters *adapter.Registry) *JournalService {
	return &JournalService{
		repo:        repo,
		policies:    policies,
		adapters:    adapters,
		subscribers: make(map[string]map[chan RunEvent]struct{}),
	}
}

// StartRun creates a new ACTIVE run in journal_db and publishes its creation event.
func (s *JournalService) StartRun(ctx context.Context, req StartRunRequest) (Run, error) {
	tid, err := parseUUID("tenant_id", req.TenantID)
	if err != nil {
		return Run{}, err
	}

	clientName := strings.TrimSpace(req.ClientName)
	if clientName == "" {
		clientName = defaultClientName
	}

	runID, err := newUUID()
	if err != nil {
		return Run{}, err
	}

	row, err := s.repo.CreateRun(ctx, journalsqlc.CreateRunParams{
		ID:            runID,
		TenantID:      tid,
		ClientName:    clientName,
		TargetCommand: req.TargetCommand,
		DryRun:        req.DryRun,
		Status:        RunStatusActive,
	})
	if err != nil {
		return Run{}, fmt.Errorf("create run: %w", err)
	}

	run := runFromRow(row)
	s.publishRun(run)

	slog.InfoContext(ctx, "run started",
		slog.String("run_id", run.ID),
		slog.String("tenant_id", run.TenantID),
		slog.String("client_name", run.ClientName),
		slog.Bool("dry_run", run.DryRun),
	)

	return run, nil
}

// CompleteRun transitions an ACTIVE run to COMPLETED. Runs that have already
// been rolled back or partially rolled back preserve their rollback status.
func (s *JournalService) CompleteRun(ctx context.Context, tenantID, runID string) (Run, error) {
	tid, err := parseUUID("tenant_id", tenantID)
	if err != nil {
		return Run{}, err
	}

	rid, err := parseUUID("run_id", runID)
	if err != nil {
		return Run{}, err
	}

	current, err := s.repo.GetRun(ctx, journalsqlc.GetRunParams{
		ID:       rid,
		TenantID: tid,
	})
	if err != nil {
		if db.IsNotFound(err) {
			return Run{}, notFoundError("run not found")
		}

		return Run{}, fmt.Errorf("get run for completion: %w", err)
	}

	if current.Status != RunStatusActive {
		return s.hydrateRun(ctx, current), nil
	}

	updated, err := s.repo.UpdateRunStatus(ctx, journalsqlc.UpdateRunStatusParams{
		ID:       rid,
		Status:   RunStatusCompleted,
		TenantID: tid,
	})
	if err != nil {
		if db.IsNotFound(err) {
			return Run{}, notFoundError("run not found")
		}

		return Run{}, fmt.Errorf("complete run: %w", err)
	}

	run := s.hydrateRun(ctx, updated)
	s.publishRun(run)

	slog.InfoContext(ctx, "run completed",
		slog.String("run_id", run.ID),
		slog.String("tenant_id", run.TenantID),
	)

	return run, nil
}

// ListRuns returns paginated runs with action counts for tenantID ordered by
// creation time descending.
func (s *JournalService) ListRuns(ctx context.Context, tenantID string, limit, offset int32) ([]Run, error) {
	tid, err := parseUUID("tenant_id", tenantID)
	if err != nil {
		return nil, err
	}

	if limit < 0 {
		return nil, validationError("limit must not be negative")
	}

	if offset < 0 {
		return nil, validationError("offset must not be negative")
	}

	if limit == 0 {
		limit = defaultListRunsLimit
	} else if limit > maxListRunsLimit {
		limit = maxListRunsLimit
	}

	rows, err := s.repo.ListRunsWithCounts(ctx, journalsqlc.ListRunsWithCountsParams{
		TenantID: tid,
		Limit:    limit,
		Offset:   offset,
	})
	if err != nil {
		return nil, fmt.Errorf("list runs: %w", err)
	}

	runs := make([]Run, 0, len(rows))
	for _, row := range rows {
		runs = append(runs, Run{
			ID:                formatUUID(row.ID),
			TenantID:          formatUUID(row.TenantID),
			ClientName:        row.ClientName,
			TargetCommand:     row.TargetCommand,
			DryRun:            row.DryRun,
			Status:            row.Status,
			CreatedAt:         timestampToTime(row.CreatedAt),
			TotalActions:      row.TotalActions,
			ReversibleActions: row.ReversibleActions,
			BlockedActions:    row.BlockedActions,
			RolledBackActions: row.RolledBackActions,
		})
	}

	return runs, nil
}

// GetRun returns a single run belonging to tenantID along with computed action counts.
func (s *JournalService) GetRun(ctx context.Context, tenantID, runID string) (Run, error) {
	tid, err := parseUUID("tenant_id", tenantID)
	if err != nil {
		return Run{}, err
	}

	rid, err := parseUUID("run_id", runID)
	if err != nil {
		return Run{}, err
	}

	row, err := s.repo.GetRun(ctx, journalsqlc.GetRunParams{
		ID:       rid,
		TenantID: tid,
	})
	if err != nil {
		if db.IsNotFound(err) {
			return Run{}, notFoundError("run not found")
		}

		return Run{}, fmt.Errorf("get run: %w", err)
	}

	actions, err := s.repo.ListActionsByRun(ctx, rid)
	if err != nil {
		return Run{}, fmt.Errorf("list actions for run counts: %w", err)
	}

	run := runFromRow(row)
	applyActionCounts(&run, actions)

	return run, nil
}

// ListActions returns all actions for runID ordered by seq_num ascending after
// verifying that runID belongs to tenantID.
func (s *JournalService) ListActions(ctx context.Context, tenantID, runID string) ([]Action, error) {
	tid, err := parseUUID("tenant_id", tenantID)
	if err != nil {
		return nil, err
	}

	rid, err := parseUUID("run_id", runID)
	if err != nil {
		return nil, err
	}

	if _, err := s.repo.GetRun(ctx, journalsqlc.GetRunParams{
		ID:       rid,
		TenantID: tid,
	}); err != nil {
		if db.IsNotFound(err) {
			return nil, notFoundError("run not found")
		}

		return nil, fmt.Errorf("verify run ownership: %w", err)
	}

	rows, err := s.repo.ListActionsByRun(ctx, rid)
	if err != nil {
		return nil, fmt.Errorf("list actions: %w", err)
	}

	actions := make([]Action, 0, len(rows))
	for _, row := range rows {
		actions = append(actions, actionFromRow(row))
	}

	return actions, nil
}

// GetDashboardStats returns aggregated overview metrics for tenantID.
func (s *JournalService) GetDashboardStats(ctx context.Context, tenantID string) (DashboardStats, error) {
	tid, err := parseUUID("tenant_id", tenantID)
	if err != nil {
		return DashboardStats{}, err
	}

	row, err := s.repo.GetDashboardStats(ctx, tid)
	if err != nil {
		return DashboardStats{}, fmt.Errorf("get dashboard stats: %w", err)
	}

	return DashboardStats{
		ActiveRuns:        row.ActiveRuns,
		BlockedActions:    row.BlockedActions,
		ReversibleWrites:  row.ReversibleWrites,
		RolledBackActions: row.RolledBackActions,
	}, nil
}

// ListAdapters returns metadata for all registered connector adapters.
func (s *JournalService) ListAdapters() []adapter.Info {
	if s.adapters == nil {
		return []adapter.Info{}
	}

	return s.adapters.List()
}

// SubscribeRun subscribes to live action and run status events for runID after
// verifying tenant ownership. Events are dropped for slow subscribers so
// interception and rollback never block. The returned channel is closed when
// unsubscribe is called or ctx is canceled.
func (s *JournalService) SubscribeRun(ctx context.Context, tenantID, runID string) (<-chan RunEvent, func(), error) {
	tid, err := parseUUID("tenant_id", tenantID)
	if err != nil {
		return nil, nil, err
	}

	rid, err := parseUUID("run_id", runID)
	if err != nil {
		return nil, nil, err
	}

	if _, err := s.repo.GetRun(ctx, journalsqlc.GetRunParams{
		ID:       rid,
		TenantID: tid,
	}); err != nil {
		if db.IsNotFound(err) {
			return nil, nil, notFoundError("run not found")
		}

		return nil, nil, fmt.Errorf("verify run for subscription: %w", err)
	}

	canonicalRunID := formatUUID(rid)
	ch := make(chan RunEvent, watchRunBufferSize)

	s.subMu.Lock()
	subs, ok := s.subscribers[canonicalRunID]
	if !ok {
		subs = make(map[chan RunEvent]struct{})
		s.subscribers[canonicalRunID] = subs
	}
	subs[ch] = struct{}{}
	s.subMu.Unlock()

	var once sync.Once

	removeSub := func() {
		once.Do(func() {
			s.subMu.Lock()
			if currentSubs, exists := s.subscribers[canonicalRunID]; exists {
				delete(currentSubs, ch)
				if len(currentSubs) == 0 {
					delete(s.subscribers, canonicalRunID)
				}
			}
			close(ch)
			s.subMu.Unlock()
		})
	}

	stopAfterFunc := context.AfterFunc(ctx, removeSub)

	unsubscribe := func() {
		stopAfterFunc()
		removeSub()
	}

	return ch, unsubscribe, nil
}

func (s *JournalService) publishAction(action Action) {
	s.publish(action.RunID, RunEvent{
		Action:     new(action),
		OccurredAt: time.Now().UTC(),
	})
}

func (s *JournalService) publishRun(run Run) {
	s.publish(run.ID, RunEvent{
		Run:        new(run),
		OccurredAt: time.Now().UTC(),
	})
}

func (s *JournalService) publish(runID string, ev RunEvent) {
	s.subMu.RLock()
	defer s.subMu.RUnlock()

	for ch := range s.subscribers[runID] {
		select {
		case ch <- ev:
		default:
		}
	}
}

func (s *JournalService) hydrateRun(ctx context.Context, row journalsqlc.Run) Run {
	run := runFromRow(row)

	actions, err := s.repo.ListActionsByRun(ctx, row.ID)
	if err != nil {
		slog.WarnContext(ctx, "failed to load run action counts",
			slog.String("run_id", run.ID),
			slog.Any("error", err),
		)

		return run
	}

	applyActionCounts(&run, actions)

	return run
}

func runFromRow(row journalsqlc.Run) Run {
	return Run{
		ID:            formatUUID(row.ID),
		TenantID:      formatUUID(row.TenantID),
		ClientName:    row.ClientName,
		TargetCommand: row.TargetCommand,
		DryRun:        row.DryRun,
		Status:        row.Status,
		CreatedAt:     timestampToTime(row.CreatedAt),
	}
}

func actionFromRow(row journalsqlc.Action) Action {
	return Action{
		ID:              formatUUID(row.ID),
		RunID:           formatUUID(row.RunID),
		SeqNum:          row.SeqNum,
		ToolName:        row.ToolName,
		AdapterName:     row.AdapterName,
		Classification:  row.Classification,
		ArgumentsJSON:   cloneRawJSON(row.ArgumentsJson),
		BeforeStateJSON: cloneRawJSON(row.BeforeStateJson),
		AfterStateJSON:  cloneRawJSON(row.AfterStateJson),
		InversePlanJSON: cloneRawJSON(row.InversePlanJson),
		Status:          row.Status,
		ErrorMessage:    row.ErrorMessage.Ptr(),
		CreatedAt:       timestampToTime(row.CreatedAt),
		RolledBackAt:    timestampToTimePtr(row.RolledBackAt),
	}
}

func applyActionCounts(run *Run, actions []journalsqlc.Action) {
	run.TotalActions = int64(len(actions))
	run.ReversibleActions = 0
	run.BlockedActions = 0
	run.RolledBackActions = 0

	for _, a := range actions {
		if a.Classification == string(policy.Reversible) {
			run.ReversibleActions++
		}
		if a.Status == ActionStatusBlocked {
			run.BlockedActions++
		}
		if a.Status == ActionStatusRolledBack {
			run.RolledBackActions++
		}
	}
}

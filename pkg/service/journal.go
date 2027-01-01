package service

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	null "github.com/aarondl/null/v9"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/firstaxel/monitoring/pkg/adapter"
	"github.com/firstaxel/monitoring/pkg/db"
	journalsqlc "github.com/firstaxel/monitoring/pkg/db/journal/sqlc"
	"github.com/firstaxel/monitoring/pkg/events"
	"github.com/firstaxel/monitoring/pkg/policy"
)

const (
	defaultListRunsLimit    = 50
	maxListRunsLimit        = 200
	watchRunBufferSize      = 64
	defaultClientName       = "unknown"
	runEventsChannel        = "monitoring_run_events"
	notifyEventTimeout      = 2 * time.Second
	listenReconnectDelay    = time.Second
	remoteEventFetchTimeout = 5 * time.Second
	runEventKindAction      = "action"
	runEventKindRun         = "run"
)

// runEventNotifier is an optional interface implemented by *journaldb.DB for
// cross-process WatchRun event propagation over PostgreSQL LISTEN/NOTIFY.
type runEventNotifier interface {
	Notify(ctx context.Context, channel, payload string) error
	Listen(ctx context.Context, channel string, onPayload func(string)) error
}

type runEventReadyNotifier interface {
	ListenReady(ctx context.Context, channel string, onReady func(), onPayload func(string)) error
}

type runEventNotification struct {
	SourceID string `json:"source_id"`
	RunID    string `json:"run_id"`
	TenantID string `json:"tenant_id,omitempty"`
	Kind     string `json:"kind"`
	ActionID string `json:"action_id,omitempty"`
}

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

// RunQuotaEnforcer optionally checks whether an organization may start a new
// monitored run. It is intentionally invoked only in StartRun so already-
// executed tool actions and rollbacks are never blocked by quota.
type RunQuotaEnforcer interface {
	CheckStartRun(ctx context.Context, orgID string) error
}

// RecordRemoteActionRequest contains the inputs for persisting an action
// intercepted on a remote agent-undo proxy client.
type RecordRemoteActionRequest struct {
	TenantID        string
	RunID           string
	ToolName        string
	AdapterName     string
	Classification  string
	ArgumentsJSON   json.RawMessage
	BeforeStateJSON json.RawMessage
	AfterStateJSON  json.RawMessage
	InversePlanJSON json.RawMessage
	Status          string
	ErrorMessage    *string
}

// JournalMetrics records domain metrics for intercepted actions and rollbacks.
type JournalMetrics interface {
	RecordAction(classification, status, adapter string)
	RecordInterceptDuration(adapter, classification string, d time.Duration)
	RecordRollback(status, adapter string)
}

// JournalService owns run lifecycle, action interception, rollback execution,
// live WatchRun subscriptions, and journal queries backed exclusively by
// journal_db.
type JournalService struct {
	repo                       JournalRepository
	policies                   PolicyProvider
	adapters                   *adapter.Registry
	notifier                   runEventNotifier
	metrics                    JournalMetrics
	instanceID                 string
	disableServerLocalAdapters atomic.Bool

	quotaMu       sync.RWMutex
	quotaEnforcer RunQuotaEnforcer

	busMu sync.RWMutex
	bus   events.Bus

	rollbackLeaseTTL time.Duration

	subMu          sync.RWMutex
	subscribers    map[string]map[chan RunEvent]struct{}
	totalSubs      int
	listenerCancel context.CancelFunc
	listenerReady  chan struct{}
}

// JournalOption configures optional behavior on JournalService.
type JournalOption func(*JournalService)

// WithDisableServerLocalAdapters prevents server-side rollbacks from executing
// host-local filesystem inverse plans, recording those steps as
// RollbackStepSkippedClientOnly instead.
func WithDisableServerLocalAdapters(disabled bool) JournalOption {
	return func(s *JournalService) {
		s.disableServerLocalAdapters.Store(disabled)
	}
}

// WithQuotaEnforcer installs an optional RunQuotaEnforcer checked only in
// StartRun before creating a new run.
func WithQuotaEnforcer(enforcer RunQuotaEnforcer) JournalOption {
	return func(s *JournalService) {
		s.quotaMu.Lock()
		s.quotaEnforcer = enforcer
		s.quotaMu.Unlock()
	}
}

// WithJournalEventBus installs an optional event bus for publishing run
// lifecycle, ActionRecordedEvent, and RollbackEvent messages. Publish errors
// are logged and never fail runs, actions, or rollbacks.
func WithJournalEventBus(bus events.Bus) JournalOption {
	return func(s *JournalService) {
		s.busMu.Lock()
		s.bus = bus
		s.busMu.Unlock()
	}
}

// WithJournalMetrics installs an optional JournalMetrics collector for
// action, intercept-duration, and rollback Prometheus metrics.
func WithJournalMetrics(metrics JournalMetrics) JournalOption {
	return func(s *JournalService) {
		s.metrics = metrics
	}
}

// WithRollbackLeaseTTL configures the inactivity TTL for remote rollback leases.
// Non-positive values keep the default TTL (5 minutes).
func WithRollbackLeaseTTL(ttl time.Duration) JournalOption {
	return func(s *JournalService) {
		if ttl > 0 {
			s.rollbackLeaseTTL = ttl
		}
	}
}

// NewJournalService creates a JournalService backed by repo, policies, and adapters.
func NewJournalService(repo JournalRepository, policies PolicyProvider, adapters *adapter.Registry, opts ...JournalOption) *JournalService {
	var notifier runEventNotifier
	if n, ok := repo.(runEventNotifier); ok {
		notifier = n
	}

	var instanceID string
	if id, err := newUUID(); err == nil {
		instanceID = formatUUID(id)
	} else {
		instanceID = fmt.Sprintf("inst-%d", time.Now().UnixNano())
	}

	svc := &JournalService{
		repo:             repo,
		policies:         policies,
		adapters:         adapters,
		notifier:         notifier,
		instanceID:       instanceID,
		rollbackLeaseTTL: defaultRollbackLeaseTTL,
		subscribers:      make(map[string]map[chan RunEvent]struct{}),
	}

	for _, opt := range opts {
		if opt != nil {
			opt(svc)
		}
	}

	return svc
}

// SetAllowServerLocalAdapters controls whether server-side rollbacks may
// execute host-local adapters such as filesystem.
func (s *JournalService) SetAllowServerLocalAdapters(allow bool) {
	s.disableServerLocalAdapters.Store(!allow)
}

// SetQuotaEnforcer sets or clears the optional RunQuotaEnforcer checked in
// StartRun.
func (s *JournalService) SetQuotaEnforcer(enforcer RunQuotaEnforcer) {
	s.quotaMu.Lock()
	s.quotaEnforcer = enforcer
	s.quotaMu.Unlock()
}

func (s *JournalService) checkStartRunQuota(ctx context.Context, orgID string) error {
	s.quotaMu.RLock()
	enforcer := s.quotaEnforcer
	s.quotaMu.RUnlock()

	if enforcer == nil {
		return nil
	}

	return enforcer.CheckStartRun(ctx, orgID)
}

// StartRun creates a new ACTIVE run in journal_db and publishes its creation event.
func (s *JournalService) StartRun(ctx context.Context, req StartRunRequest) (Run, error) {
	tid, err := parseUUID("tenant_id", req.TenantID)
	if err != nil {
		return Run{}, err
	}

	if err := s.checkStartRunQuota(ctx, formatUUID(tid)); err != nil {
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
	s.publishRun(ctx, run)
	s.publishRunLifecycleEvent(ctx, events.SubjectRunStarted, run)

	slog.InfoContext(ctx, "run started",
		slog.String("run_id", run.ID),
		slog.String("tenant_id", run.TenantID),
		slog.String("client_name", run.ClientName),
		slog.Bool("dry_run", run.DryRun),
	)

	return run, nil
}

// RecordRemoteAction verifies run ownership, atomically assigns seq_num,
// persists an action reported by a remote agent-undo proxy client, and
// publishes a WatchRun action event. Quota is intentionally never checked here
// so mutations that already executed downstream are always recorded.
func (s *JournalService) RecordRemoteAction(ctx context.Context, req RecordRemoteActionRequest) (Action, error) {
	tid, err := parseUUID("tenant_id", req.TenantID)
	if err != nil {
		return Action{}, err
	}

	rid, err := parseUUID("run_id", req.RunID)
	if err != nil {
		return Action{}, err
	}

	toolName := strings.TrimSpace(req.ToolName)
	if toolName == "" {
		return Action{}, validationError("tool_name is required")
	}

	adapterName := strings.TrimSpace(req.AdapterName)
	if adapterName == "" {
		return Action{}, validationError("adapter_name is required")
	}

	classification := policy.Classification(strings.ToUpper(strings.TrimSpace(req.Classification)))
	if !classification.Valid() {
		return Action{}, validationError(fmt.Sprintf("invalid classification %q", req.Classification))
	}

	status := strings.ToUpper(strings.TrimSpace(req.Status))
	if !isValidActionStatus(status) {
		return Action{}, validationError(fmt.Sprintf("invalid action status %q", req.Status))
	}

	args, err := normalizeJSONArgs(req.ArgumentsJSON)
	if err != nil {
		return Action{}, err
	}

	if _, err := s.repo.GetRun(ctx, journalsqlc.GetRunParams{
		ID:       rid,
		TenantID: tid,
	}); err != nil {
		if db.IsNotFound(err) {
			return Action{}, notFoundError("run not found")
		}

		return Action{}, fmt.Errorf("verify run for remote action: %w", err)
	}

	saveCtx, cancel := persistContext(ctx)
	defer cancel()

	var errMsg null.String
	if req.ErrorMessage != nil {
		errMsg = null.StringFrom(*req.ErrorMessage)
	}

	action, err := s.persistAction(saveCtx, actionRecordParams{
		runID:           rid,
		toolName:        toolName,
		adapterName:     adapterName,
		classification:  classification,
		argumentsJSON:   args,
		beforeStateJSON: sanitizeOptionalJSON(req.BeforeStateJSON),
		afterStateJSON:  sanitizeOptionalJSON(req.AfterStateJSON),
		inversePlanJSON: sanitizeOptionalJSON(req.InversePlanJSON),
		status:          status,
		errorMessage:    errMsg,
	})
	if err != nil {
		return Action{}, err
	}

	s.recordActionMetric(action.Classification, action.Status, action.AdapterName)
	s.publishAction(saveCtx, action)
	s.publishActionRecordedEvent(saveCtx, formatUUID(tid), action)

	return action, nil
}

func isValidActionStatus(status string) bool {
	switch status {
	case ActionStatusExecuted,
		ActionStatusBlocked,
		ActionStatusDryRun,
		ActionStatusFailed:
		return true
	default:
		return false
	}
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

	canonicalRunID := formatUUID(rid)

	unlock, locked, err := s.repo.TryAdvisoryLock(ctx, rollbackLockKey(rid))
	if err != nil {
		return Run{}, fmt.Errorf("acquire run completion lock: %w", err)
	}

	if !locked {
		current, getErr := s.repo.GetRun(ctx, journalsqlc.GetRunParams{
			ID:       rid,
			TenantID: tid,
		})
		if getErr != nil {
			if db.IsNotFound(getErr) {
				return Run{}, notFoundError("run not found")
			}

			return Run{}, fmt.Errorf("get run while rollback in progress: %w", getErr)
		}

		slog.InfoContext(ctx, "skipping run completion while rollback is in progress",
			slog.String("run_id", canonicalRunID),
			slog.String("tenant_id", formatUUID(tid)),
		)

		return s.hydrateRun(ctx, current), nil
	}

	defer func() {
		if unlockErr := unlock(); unlockErr != nil {
			slog.WarnContext(ctx, "failed to release run completion advisory lock",
				slog.String("run_id", canonicalRunID),
				slog.Any("error", unlockErr),
			)
		}
	}()

	hasLease, err := s.repo.HasActiveRollbackLeaseForRun(ctx, journalsqlc.HasActiveRollbackLeaseForRunParams{
		RunID:     rid,
		ExpiresAt: pgtype.Timestamptz{Time: time.Now().UTC(), Valid: true},
	})
	if err != nil {
		return Run{}, fmt.Errorf("check active rollback lease: %w", err)
	}
	if hasLease {
		current, getErr := s.repo.GetRun(ctx, journalsqlc.GetRunParams{
			ID:       rid,
			TenantID: tid,
		})
		if getErr != nil {
			if db.IsNotFound(getErr) {
				return Run{}, notFoundError("run not found")
			}

			return Run{}, fmt.Errorf("get run while remote rollback lease is active: %w", getErr)
		}

		slog.InfoContext(ctx, "skipping run completion while remote rollback lease is active",
			slog.String("run_id", canonicalRunID),
			slog.String("tenant_id", formatUUID(tid)),
		)

		return s.hydrateRun(ctx, current), nil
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
	s.publishRun(ctx, run)
	s.publishRunLifecycleEvent(ctx, events.SubjectRunCompleted, run)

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

	var readyCh <-chan struct{}

	s.subMu.Lock()
	subs, ok := s.subscribers[canonicalRunID]
	if !ok {
		subs = make(map[chan RunEvent]struct{})
		s.subscribers[canonicalRunID] = subs
	}
	subs[ch] = struct{}{}
	s.totalSubs++
	if s.totalSubs == 1 && s.notifier != nil && s.listenerCancel == nil {
		listenCtx, cancel := context.WithCancel(context.Background())
		chReady := make(chan struct{})
		s.listenerCancel = cancel
		s.listenerReady = chReady
		go s.runNotificationListener(listenCtx, chReady)
	}
	readyCh = s.listenerReady
	s.subMu.Unlock()

	var once sync.Once

	removeSub := func() {
		once.Do(func() {
			s.subMu.Lock()
			if currentSubs, exists := s.subscribers[canonicalRunID]; exists {
				if _, subPresent := currentSubs[ch]; subPresent {
					delete(currentSubs, ch)
					s.totalSubs--
				}
				if len(currentSubs) == 0 {
					delete(s.subscribers, canonicalRunID)
				}
			}
			if s.totalSubs <= 0 && s.listenerCancel != nil {
				s.listenerCancel()
				s.listenerCancel = nil
				s.listenerReady = nil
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

	if readyCh != nil {
		select {
		case <-readyCh:
		case <-ctx.Done():
			unsubscribe()

			return nil, nil, ctx.Err()
		}
	}

	return ch, unsubscribe, nil
}

type runLifecycleEvent struct {
	events.Envelope
	RunID      string `json:"run_id"`
	Status     string `json:"status"`
	ClientName string `json:"client_name,omitempty"`
	DryRun     bool   `json:"dry_run,omitempty"`
}

func (s *JournalService) eventBus() events.Bus {
	s.busMu.RLock()
	defer s.busMu.RUnlock()

	return s.bus
}

func (s *JournalService) recordActionMetric(classification, status, adapterName string) {
	if s.metrics == nil {
		return
	}

	s.metrics.RecordAction(classification, status, adapterName)
}

func (s *JournalService) recordInterceptDurationMetric(adapterName, classification string, d time.Duration) {
	if s.metrics == nil {
		return
	}

	s.metrics.RecordInterceptDuration(adapterName, classification, d)
}

func (s *JournalService) recordRollbackMetric(status, adapterName string) {
	if s.metrics == nil {
		return
	}

	s.metrics.RecordRollback(status, adapterName)
}

func (s *JournalService) publishActionRecordedEvent(ctx context.Context, tenantID string, action Action) {
	payloadBytes := int64(len(action.ArgumentsJSON) + len(action.BeforeStateJSON) + len(action.AfterStateJSON) + len(action.InversePlanJSON))

	publishBestEffort(ctx, s.eventBus(), tenantID, events.SubjectActionRecorded, func(env events.Envelope) any {
		return events.ActionRecordedEvent{
			Envelope:       env,
			RunID:          action.RunID,
			ActionID:       action.ID,
			SeqNum:         int64(action.SeqNum),
			ToolName:       action.ToolName,
			Adapter:        action.AdapterName,
			Classification: action.Classification,
			Status:         action.Status,
			PayloadBytes:   payloadBytes,
		}
	})
}

func (s *JournalService) publishRunLifecycleEvent(ctx context.Context, subject string, run Run) {
	publishBestEffort(ctx, s.eventBus(), run.TenantID, subject, func(env events.Envelope) any {
		return runLifecycleEvent{
			Envelope:   env,
			RunID:      run.ID,
			Status:     run.Status,
			ClientName: run.ClientName,
			DryRun:     run.DryRun,
		}
	})
}

func (s *JournalService) publishRollbackEvent(
	ctx context.Context,
	tenantID string,
	subject string,
	runID string,
	status string,
	rolledBackCount int,
	failedCount int,
	skippedCount int,
	targetSeq *int32,
	errMsg string,
) {
	var targetSeq64 *int64
	if targetSeq != nil {
		targetSeq64 = new(int64(*targetSeq))
	}

	publishBestEffort(ctx, s.eventBus(), tenantID, subject, func(env events.Envelope) any {
		return events.RollbackEvent{
			Envelope:        env,
			RunID:           runID,
			Status:          status,
			RolledBackCount: rolledBackCount,
			FailedCount:     failedCount,
			SkippedCount:    skippedCount,
			TargetSeq:       targetSeq64,
			ErrorMessage:    errMsg,
		}
	})
}

func (s *JournalService) publishAction(ctx context.Context, action Action) {
	s.publishLocal(action.RunID, RunEvent{
		Action:     new(action),
		OccurredAt: time.Now().UTC(),
	})

	s.notifyRemote(ctx, runEventNotification{
		SourceID: s.instanceID,
		RunID:    action.RunID,
		Kind:     runEventKindAction,
		ActionID: action.ID,
	})
}

func (s *JournalService) publishRun(ctx context.Context, run Run) {
	s.publishLocal(run.ID, RunEvent{
		Run:        new(run),
		OccurredAt: time.Now().UTC(),
	})

	s.notifyRemote(ctx, runEventNotification{
		SourceID: s.instanceID,
		RunID:    run.ID,
		TenantID: run.TenantID,
		Kind:     runEventKindRun,
	})
}

func (s *JournalService) publishLocal(runID string, ev RunEvent) {
	s.subMu.RLock()
	defer s.subMu.RUnlock()

	for ch := range s.subscribers[runID] {
		select {
		case ch <- ev:
		default:
		}
	}
}

func (s *JournalService) hasSubscribers(runID string) bool {
	s.subMu.RLock()
	defer s.subMu.RUnlock()

	return len(s.subscribers[runID]) > 0
}

func (s *JournalService) notifyRemote(ctx context.Context, notif runEventNotification) {
	if s.notifier == nil {
		return
	}

	payload, err := json.Marshal(notif)
	if err != nil {
		slog.WarnContext(ctx, "failed to marshal run event notification",
			slog.String("run_id", notif.RunID),
			slog.String("kind", notif.Kind),
			slog.Any("error", err),
		)

		return
	}

	notifyCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), notifyEventTimeout)
	defer cancel()

	if err := s.notifier.Notify(notifyCtx, runEventsChannel, string(payload)); err != nil {
		slog.WarnContext(notifyCtx, "failed to publish cross-process run event notification",
			slog.String("run_id", notif.RunID),
			slog.String("kind", notif.Kind),
			slog.Any("error", err),
		)
	}
}

func (s *JournalService) runNotificationListener(ctx context.Context, readyCh chan struct{}) {
	var readyOnce sync.Once
	markReady := func() {
		if readyCh != nil {
			readyOnce.Do(func() {
				close(readyCh)
			})
		}
	}
	defer markReady()

	for {
		var err error
		if rn, ok := s.notifier.(runEventReadyNotifier); ok {
			err = rn.ListenReady(ctx, runEventsChannel, markReady, func(payload string) {
				s.handleRemoteNotification(ctx, payload)
			})
		} else {
			markReady()
			err = s.notifier.Listen(ctx, runEventsChannel, func(payload string) {
				s.handleRemoteNotification(ctx, payload)
			})
		}
		markReady()
		if ctx.Err() != nil {
			return
		}

		slog.WarnContext(ctx, "journal event listener disconnected; reconnecting",
			slog.String("channel", runEventsChannel),
			slog.Any("error", err),
		)

		timer := time.NewTimer(listenReconnectDelay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (s *JournalService) handleRemoteNotification(ctx context.Context, payload string) {
	var notif runEventNotification
	if err := json.Unmarshal([]byte(payload), &notif); err != nil {
		slog.WarnContext(ctx, "ignoring malformed run event notification",
			slog.Any("error", err),
		)

		return
	}

	if notif.SourceID == "" || notif.SourceID == s.instanceID {
		return
	}

	if !s.hasSubscribers(notif.RunID) {
		return
	}

	rid, err := parseUUID("run_id", notif.RunID)
	if err != nil {
		return
	}

	fetchCtx, cancel := context.WithTimeout(ctx, remoteEventFetchTimeout)
	defer cancel()

	switch notif.Kind {
	case runEventKindAction:
		if strings.TrimSpace(notif.ActionID) == "" {
			return
		}

		actions, listErr := s.repo.ListActionsByRun(fetchCtx, rid)
		if listErr != nil {
			slog.WarnContext(fetchCtx, "failed to load action for remote run event",
				slog.String("run_id", notif.RunID),
				slog.String("action_id", notif.ActionID),
				slog.Any("error", listErr),
			)

			return
		}

		for _, row := range actions {
			if formatUUID(row.ID) == notif.ActionID {
				act := actionFromRow(row)
				s.publishLocal(notif.RunID, RunEvent{
					Action:     new(act),
					OccurredAt: time.Now().UTC(),
				})

				return
			}
		}

	case runEventKindRun:
		tid, tidErr := parseUUID("tenant_id", notif.TenantID)
		if tidErr != nil {
			return
		}

		row, getErr := s.repo.GetRun(fetchCtx, journalsqlc.GetRunParams{
			ID:       rid,
			TenantID: tid,
		})
		if getErr != nil {
			slog.WarnContext(fetchCtx, "failed to load run for remote run event",
				slog.String("run_id", notif.RunID),
				slog.Any("error", getErr),
			)

			return
		}

		run := s.hydrateRun(fetchCtx, row)
		s.publishLocal(notif.RunID, RunEvent{
			Run:        new(run),
			OccurredAt: time.Now().UTC(),
		})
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

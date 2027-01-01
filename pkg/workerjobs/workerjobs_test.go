package workerjobs_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/firstaxel/monitoring/pkg/billing"
	journalsqlc "github.com/firstaxel/monitoring/pkg/db/journal/sqlc"
	"github.com/firstaxel/monitoring/pkg/email"
	"github.com/firstaxel/monitoring/pkg/events"
	"github.com/firstaxel/monitoring/pkg/service"
	"github.com/firstaxel/monitoring/pkg/workerjobs"
)

type stubEvaluator struct {
	mu   sync.Mutex
	msgs []events.Message
}

func (s *stubEvaluator) EvaluateEvent(_ context.Context, msg events.Message) error {
	s.mu.Lock()
	s.msgs = append(s.msgs, msg)
	s.mu.Unlock()
	return nil
}

type stubNotifProcessor struct {
	mu       sync.Mutex
	emails   []events.EmailJob
	webhooks []events.WebhookJob
}

func (s *stubNotifProcessor) ProcessEmailJob(_ context.Context, job events.EmailJob) error {
	s.mu.Lock()
	s.emails = append(s.emails, job)
	s.mu.Unlock()
	return nil
}

func (s *stubNotifProcessor) ProcessWebhookJob(_ context.Context, job events.WebhookJob) error {
	s.mu.Lock()
	s.webhooks = append(s.webhooks, job)
	s.mu.Unlock()
	return nil
}

type stubUsageRecorder struct {
	mu   sync.Mutex
	reqs []service.RecordUsageRequest
}

func (s *stubUsageRecorder) RecordUsage(_ context.Context, req service.RecordUsageRequest) error {
	s.mu.Lock()
	s.reqs = append(s.reqs, req)
	s.mu.Unlock()
	return nil
}

type stubEmailSender struct {
	mu   sync.Mutex
	msgs []email.Message
}

func (s *stubEmailSender) Send(_ context.Context, msg email.Message) error {
	s.mu.Lock()
	s.msgs = append(s.msgs, msg)
	s.mu.Unlock()
	return nil
}

func TestRegisterConsumersEndToEndMemoryBus(t *testing.T) {
	ctx := t.Context()
	bus := events.NewMemoryBus(32)

	eval := &stubEvaluator{}
	notif := &stubNotifProcessor{}
	usage := &stubUsageRecorder{}

	if _, err := workerjobs.RegisterConsumers(ctx, workerjobs.ConsumerConfig{}); err == nil {
		t.Fatal("expected error for nil bus")
	}
	if _, err := workerjobs.RegisterConsumers(ctx, workerjobs.ConsumerConfig{
		Bus:             bus,
		MeteringEnabled: true,
	}); err == nil {
		t.Fatal("expected error when MeteringEnabled without UsageRecorder")
	}

	names, err := workerjobs.RegisterConsumers(ctx, workerjobs.ConsumerConfig{
		Bus:             bus,
		EventEvaluator:  eval,
		Notifications:   notif,
		UsageRecorder:   usage,
		MeteringEnabled: true,
	})
	if err != nil {
		t.Fatalf("RegisterConsumers: %v", err)
	}
	if len(names) != 5 {
		t.Fatalf("expected 5 registered consumers, got %v", names)
	}

	orgID := "11111111-1111-4111-8111-111111111111"
	env, err := events.NewEnvelope(ctx, orgID)
	if err != nil {
		t.Fatalf("NewEnvelope: %v", err)
	}
	actionEv := events.ActionRecordedEvent{
		Envelope:     env,
		RunID:        "run-1",
		ActionID:     "act-1",
		SeqNum:       1,
		ToolName:     "write_file",
		Status:       service.ActionStatusExecuted,
		PayloadBytes: 256,
	}
	actionMsg, err := events.MarshalMessage(ctx, events.SubjectActionRecorded, env, actionEv)
	if err != nil {
		t.Fatalf("MarshalMessage action: %v", err)
	}
	if err := bus.Publish(ctx, events.SubjectActionRecorded, actionMsg); err != nil {
		t.Fatalf("Publish action: %v", err)
	}

	// Publish email job and webhook job.
	emailJob := events.EmailJob{Envelope: env, To: []string{"ops@example.com"}, Subject: "Alert", TextBody: "hello"}
	emailMsg, _ := events.MarshalMessage(ctx, events.SubjectJobsEmailSend, env, emailJob)
	if err := bus.Publish(ctx, events.SubjectJobsEmailSend, emailMsg); err != nil {
		t.Fatalf("Publish email job: %v", err)
	}

	webhookJob := events.WebhookJob{Envelope: env, Kind: "webhook", EventType: "ACTION_BLOCKED", Payload: json.RawMessage(`{"x":1}`)}
	whMsg, _ := events.MarshalMessage(ctx, events.SubjectJobsWebhookDeliver, env, webhookJob)
	if err := bus.Publish(ctx, events.SubjectJobsWebhookDeliver, whMsg); err != nil {
		t.Fatalf("Publish webhook job: %v", err)
	}

	// Wait until async metering fan-out publishes into JOBS_METERING and UsageRecorder receives both metrics.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		usage.mu.Lock()
		n := len(usage.reqs)
		usage.mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	if err := bus.Close(); err != nil {
		t.Fatalf("bus.Close: %v", err)
	}

	eval.mu.Lock()
	if len(eval.msgs) != 1 {
		t.Errorf("expected evaluator to receive 1 message, got %d", len(eval.msgs))
	}
	eval.mu.Unlock()

	notif.mu.Lock()
	if len(notif.emails) != 1 || len(notif.webhooks) != 1 {
		t.Errorf("expected 1 email and 1 webhook job, got emails=%d webhooks=%d", len(notif.emails), len(notif.webhooks))
	}
	notif.mu.Unlock()

	usage.mu.Lock()
	defer usage.mu.Unlock()
	if len(usage.reqs) != 2 {
		t.Fatalf("expected 2 metering usage records, got %d: %+v", len(usage.reqs), usage.reqs)
	}
	metrics := map[string]int64{}
	for _, r := range usage.reqs {
		metrics[r.Metric] = r.Delta
	}
	if metrics[billing.MetricActionsIntercepted] != 1 || metrics[billing.MetricSnapshotBytes] != 256 {
		t.Fatalf("unexpected metering metrics: %+v", metrics)
	}
}

func TestEmailConsumerStandaloneTemplateRendering(t *testing.T) {
	ctx := t.Context()
	bus := events.NewMemoryBus(8)
	sender := &stubEmailSender{}

	if _, err := workerjobs.RegisterConsumers(ctx, workerjobs.ConsumerConfig{
		Bus:         bus,
		EmailSender: sender,
	}); err != nil {
		t.Fatalf("RegisterConsumers: %v", err)
	}

	env, _ := events.NewEnvelope(ctx, "org-1")
	job := events.EmailJob{
		Envelope: env,
		To:       []string{"dev@example.com"},
		Template: email.TemplateVerifyEmail,
		Data:     map[string]any{"action_url": "https://app.example.com/v?t=1"},
	}
	msg, _ := events.MarshalMessage(ctx, events.SubjectJobsEmailSend, env, job)
	if err := bus.Publish(ctx, events.SubjectJobsEmailSend, msg); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	if err := bus.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	sender.mu.Lock()
	defer sender.mu.Unlock()
	if len(sender.msgs) != 1 || !strings.Contains(sender.msgs[0].HTMLBody, "Verify email") {
		t.Fatalf("expected rendered verify_email message, got %+v", sender.msgs)
	}
}

type fakeLocker struct {
	locked  bool
	lockErr error
	acqs    atomic.Int32
	unlocks atomic.Int32
}

func (f *fakeLocker) TryAdvisoryLock(context.Context, int64) (func() error, bool, error) {
	f.acqs.Add(1)
	if f.lockErr != nil {
		return nil, false, f.lockErr
	}
	if !f.locked {
		return nil, false, nil
	}
	return func() error {
		f.unlocks.Add(1)
		return nil
	}, true, nil
}

type fakeRetentionStore struct {
	fakeLocker
	tenants []pgtype.UUID
	pruned  []journalsqlc.PruneExpiredActionSnapshotsParams
}

func (f *fakeRetentionStore) ListTenantIDsWithUnprunedSnapshots(context.Context) ([]pgtype.UUID, error) {
	return f.tenants, nil
}

func (f *fakeRetentionStore) PruneExpiredActionSnapshots(_ context.Context, arg journalsqlc.PruneExpiredActionSnapshotsParams) (int64, error) {
	f.pruned = append(f.pruned, arg)
	return 3, nil
}

type fakeRetentionLookup struct {
	days map[string]int
}

func (l fakeRetentionLookup) CheckStartRun(context.Context, string) error  { return nil }
func (l fakeRetentionLookup) CheckAddMember(context.Context, string) error { return nil }
func (l fakeRetentionLookup) RetentionDays(_ context.Context, orgID string) (int, error) {
	return l.days[orgID], nil
}

type fakeUsageFlusher struct {
	calls atomic.Int32
}

func (f *fakeUsageFlusher) FlushUnsyncedUsage(context.Context) (service.FlushUsageResult, error) {
	f.calls.Add(1)
	return service.FlushUsageResult{Flushed: 2}, nil
}

type fakeAuthCleaner struct {
	fakeLocker
	sessionsCalled    bool
	invitationsCalled bool
	tokensCalled      bool
	deviceCodesCalled bool
	partialErr        error
}

func (f *fakeAuthCleaner) DeleteExpiredSessions(context.Context) (int64, error) {
	f.sessionsCalled = true
	return 4, f.partialErr
}

func (f *fakeAuthCleaner) DeleteExpiredOrAcceptedInvitations(context.Context) (int64, error) {
	f.invitationsCalled = true
	return 2, nil
}

func (f *fakeAuthCleaner) DeleteExpiredEmailVerificationTokens(context.Context) (int64, error) {
	f.tokensCalled = true
	return 1, nil
}

func (f *fakeAuthCleaner) DeleteExpiredDeviceAuthCodes(context.Context) (int64, error) {
	f.deviceCodesCalled = true
	return 3, nil
}

func TestSchedulerCronJobsAndAdvisoryLocks(t *testing.T) {
	ctx := t.Context()
	fixedNow := time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)

	var tid1, tid2 pgtype.UUID
	_ = tid1.Scan("11111111-1111-4111-8111-111111111111")
	_ = tid2.Scan("22222222-2222-4222-8222-222222222222")

	retStore := &fakeRetentionStore{
		fakeLocker: fakeLocker{locked: true},
		tenants:    []pgtype.UUID{tid1, tid2},
	}
	billingLocker := &fakeLocker{locked: true}
	flusher := &fakeUsageFlusher{}
	authCleaner := &fakeAuthCleaner{
		fakeLocker: fakeLocker{locked: true},
		partialErr: errors.New("temp db error"),
	}

	sched, err := workerjobs.NewScheduler(workerjobs.SchedulerConfig{
		RetentionStore: retStore,
		RetentionLookup: fakeRetentionLookup{days: map[string]int{
			tid1.String(): 30,
			tid2.String(): 0, // retain forever -> skipped
		}},
		BillingLocker: billingLocker,
		UsageFlusher:  flusher,
		AuthCleaner:   authCleaner,
		Clock:         func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewScheduler: %v", err)
	}

	if jobs := sched.EnabledJobs(); len(jobs) != 3 {
		t.Fatalf("expected 3 enabled jobs, got %v", jobs)
	}

	// Retention prune runs only for tid1 and unlocks.
	if err := sched.RunRetentionPrune(ctx); err != nil {
		t.Fatalf("RunRetentionPrune: %v", err)
	}
	if len(retStore.pruned) != 1 || retStore.pruned[0].TenantID != tid1 {
		t.Fatalf("expected only tid1 pruned, got %+v", retStore.pruned)
	}
	wantCutoff := fixedNow.AddDate(0, 0, -30)
	if !retStore.pruned[0].CreatedAt.Time.Equal(wantCutoff) {
		t.Fatalf("unexpected cutoff: got %v want %v", retStore.pruned[0].CreatedAt.Time, wantCutoff)
	}
	if retStore.unlocks.Load() != 1 {
		t.Fatalf("expected retention advisory lock unlocked once, got %d", retStore.unlocks.Load())
	}

	// Busy lock skips retention prune cleanly.
	retStore.locked = false
	retStore.pruned = nil
	if err := sched.RunRetentionPrune(ctx); err != nil {
		t.Fatalf("RunRetentionPrune busy lock: %v", err)
	}
	if len(retStore.pruned) != 0 {
		t.Fatalf("expected busy lock to skip prune, got %+v", retStore.pruned)
	}

	// Stripe usage report acquires and releases billing advisory lock.
	if err := sched.RunStripeUsageReport(ctx); err != nil {
		t.Fatalf("RunStripeUsageReport: %v", err)
	}
	if flusher.calls.Load() != 1 || billingLocker.unlocks.Load() != 1 {
		t.Fatalf("unexpected stripe usage report state: calls=%d unlocks=%d", flusher.calls.Load(), billingLocker.unlocks.Load())
	}

	// Auth cleanup runs all 4 methods, surfaces partial error, and still unlocks.
	if err := sched.RunAuthCleanup(ctx); err == nil {
		t.Fatal("expected partial error surfaced from RunAuthCleanup")
	}
	if !authCleaner.sessionsCalled || !authCleaner.invitationsCalled || !authCleaner.tokensCalled || !authCleaner.deviceCodesCalled {
		t.Fatalf("expected all 4 auth cleanup methods invoked, got %+v", authCleaner)
	}
	if authCleaner.unlocks.Load() != 1 {
		t.Fatalf("expected auth cleanup lock unlocked even on error, got %d", authCleaner.unlocks.Load())
	}
}

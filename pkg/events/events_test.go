package events_test

import (
	"bytes"
	"context"
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/firstaxel/monitoring/pkg/events"
	"github.com/firstaxel/monitoring/pkg/log"
)

func TestMemoryBusWildcardAndFanOutIsolation(t *testing.T) {
	bus := events.NewMemoryBus(16)
	ctx := t.Context()

	var (
		wg            sync.WaitGroup
		mu            sync.Mutex
		subAReceived  events.Message
		subBReceived  events.Message
		subAReqID     string
		subBReqID     string
		subACount     atomic.Int32
		subBCount     atomic.Int32
		exactOnlySeen atomic.Int32
	)
	wg.Add(5)

	if err := bus.Subscribe(ctx, events.StreamAgentEvents, "sub_a", events.SubjectAgentEventsAll, func(msgCtx context.Context, msg events.Message) error {
		if msg.ID == "evt-1" {
			mu.Lock()
			subAReqID = log.RequestIDFromContext(msgCtx)
			subAReceived = events.Message{
				ID:      msg.ID,
				Subject: msg.Subject,
				Headers: msg.Headers,
				Data:    bytes.Clone(msg.Data),
			}
			mu.Unlock()
		}
		// Mutate headers and payload in-place to verify subscriber B is isolated.
		msg.Headers["mutated"] = "by-a"
		if len(msg.Data) > 0 {
			msg.Data[0] = 'X'
		}
		subACount.Add(1)
		wg.Done()
		return nil
	}); err != nil {
		t.Fatalf("subscribe sub_a: %v", err)
	}

	if err := bus.Subscribe(ctx, events.StreamAgentEvents, "sub_b", "agent.events.>", func(msgCtx context.Context, msg events.Message) error {
		if msg.ID == "evt-1" {
			mu.Lock()
			subBReqID = log.RequestIDFromContext(msgCtx)
			subBReceived = events.Message{
				ID:      msg.ID,
				Subject: msg.Subject,
				Headers: map[string]string{
					"mutated":              msg.Headers["mutated"],
					"original":             msg.Headers["original"],
					events.HeaderEventID:   msg.Headers[events.HeaderEventID],
					events.HeaderOrgID:     msg.Headers[events.HeaderOrgID],
					events.HeaderRequestID: msg.Headers[events.HeaderRequestID],
				},
				Data: bytes.Clone(msg.Data),
			}
			mu.Unlock()
		}
		subBCount.Add(1)
		wg.Done()
		return nil
	}); err != nil {
		t.Fatalf("subscribe sub_b: %v", err)
	}

	if err := bus.Subscribe(ctx, events.StreamAgentEvents, "sub_exact", events.SubjectActionRecorded, func(_ context.Context, _ events.Message) error {
		exactOnlySeen.Add(1)
		wg.Done()
		return nil
	}); err != nil {
		t.Fatalf("subscribe sub_exact: %v", err)
	}

	origPayload := []byte(`{"ok":true}`)
	pubCtx := log.WithRequestID(ctx, "req-fanout-1")
	if err := bus.Publish(pubCtx, events.SubjectActionRecorded, events.Message{
		ID:      "evt-1",
		Headers: map[string]string{"original": "yes"},
		Data:    origPayload,
	}); err != nil {
		t.Fatalf("publish: %v", err)
	}

	// Also publish a non-matching subject for exactOnlySeen (wildcard still matches).
	if err := bus.Publish(pubCtx, events.SubjectPolicyUpdated, events.Message{
		ID:   "evt-2",
		Data: []byte(`{"policy":1}`),
	}); err != nil {
		t.Fatalf("publish policy updated: %v", err)
	}

	waitDone := make(chan struct{})
	go func() {
		wg.Wait()
		close(waitDone)
	}()

	select {
	case <-waitDone:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for fan-out: a=%d b=%d exact=%d", subACount.Load(), subBCount.Load(), exactOnlySeen.Load())
	}

	if err := bus.Close(); err != nil {
		t.Fatalf("bus.Close: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()

	if subAReceived.ID != "evt-1" {
		t.Errorf("sub_a expected evt-1, got %q", subAReceived.ID)
	}
	if subBReceived.Headers["mutated"] != "" {
		t.Errorf("sub_b observed header mutation from sub_a: %v", subBReceived.Headers)
	}
	if !bytes.Equal(subBReceived.Data, origPayload) {
		t.Errorf("sub_b observed data mutation from sub_a: got %q, want %q", subBReceived.Data, origPayload)
	}
	if subAReqID != "req-fanout-1" || subBReqID != "req-fanout-1" {
		t.Errorf("request_id did not propagate: a=%q b=%q", subAReqID, subBReqID)
	}
	if subACount.Load() != 2 || subBCount.Load() != 2 {
		t.Errorf("expected wildcard subscribers to see 2 messages each, got a=%d b=%d", subACount.Load(), subBCount.Load())
	}
	if exactOnlySeen.Load() != 1 {
		t.Errorf("expected exact subscriber to see only 1 message, got %d", exactOnlySeen.Load())
	}
}

func TestMemoryBusRetryAndPerConsumerDLQ(t *testing.T) {
	bus := events.NewMemoryBus(
		16,
		events.WithMemoryMaxDeliver(3),
		events.WithMemoryRetryDelay(5*time.Millisecond),
	)
	ctx := t.Context()

	var (
		attempts1 atomic.Int32
		attempts2 atomic.Int32
		dlqMu     sync.Mutex
		dlqMsgs   []events.Message
	)

	dlqReady := make(chan struct{})

	if err := bus.Subscribe(ctx, events.StreamDLQ, "dlq_sink", events.SubjectDLQAll, func(_ context.Context, msg events.Message) error {
		dlqMu.Lock()
		dlqMsgs = append(dlqMsgs, msg)
		if len(dlqMsgs) == 2 {
			close(dlqReady)
		}
		dlqMu.Unlock()
		return nil
	}); err != nil {
		t.Fatalf("subscribe dlq_sink: %v", err)
	}

	if err := bus.Subscribe(ctx, events.StreamAgentEvents, "consumer_one", events.SubjectActionRecorded, func(_ context.Context, _ events.Message) error {
		attempts1.Add(1)
		return errors.New("boom one")
	}); err != nil {
		t.Fatalf("subscribe consumer_one: %v", err)
	}

	if err := bus.Subscribe(ctx, events.StreamAgentEvents, "consumer_two", events.SubjectActionRecorded, func(_ context.Context, _ events.Message) error {
		attempts2.Add(1)
		return errors.New("boom two")
	}); err != nil {
		t.Fatalf("subscribe consumer_two: %v", err)
	}

	if err := bus.Publish(ctx, events.SubjectActionRecorded, events.Message{
		ID:   "evt-fail-1",
		Data: []byte(`{"action":"x"}`),
	}); err != nil {
		t.Fatalf("publish: %v", err)
	}

	select {
	case <-dlqReady:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for DLQ messages (attempts1=%d attempts2=%d)", attempts1.Load(), attempts2.Load())
	}

	if err := bus.Close(); err != nil {
		t.Fatalf("bus.Close: %v", err)
	}

	if attempts1.Load() != 3 || attempts2.Load() != 3 {
		t.Fatalf("expected 3 attempts per consumer, got c1=%d c2=%d", attempts1.Load(), attempts2.Load())
	}

	dlqMu.Lock()
	defer dlqMu.Unlock()

	if len(dlqMsgs) != 2 {
		t.Fatalf("expected 2 DLQ messages, got %d", len(dlqMsgs))
	}

	if dlqMsgs[0].ID == dlqMsgs[1].ID {
		t.Fatalf("expected distinct per-consumer DLQ IDs, both were %q", dlqMsgs[0].ID)
	}

	seenConsumers := map[string]bool{}
	for _, m := range dlqMsgs {
		if m.Subject != events.SubjectDLQPrefix+events.SubjectActionRecorded {
			t.Errorf("unexpected DLQ subject %q", m.Subject)
		}
		if m.Headers[events.HeaderEventID] != "evt-fail-1" {
			t.Errorf("expected original event ID preserved, got %q", m.Headers[events.HeaderEventID])
		}
		if m.Headers[events.HeaderDeliveryCount] != "3" {
			t.Errorf("expected delivery count 3, got %q", m.Headers[events.HeaderDeliveryCount])
		}
		if m.Headers[events.HeaderSourceStream] != events.StreamAgentEvents {
			t.Errorf("unexpected source stream %q", m.Headers[events.HeaderSourceStream])
		}
		seenConsumers[m.Headers[events.HeaderSourceConsumer]] = true
	}

	if !seenConsumers["consumer_one"] || !seenConsumers["consumer_two"] {
		t.Fatalf("expected both consumers in DLQ metadata, got %v", seenConsumers)
	}
}

func TestMemoryBusCloseDrainsWithoutGoroutineLeak(t *testing.T) {
	baseGoroutines := runtime.NumGoroutine()

	bus := events.NewMemoryBus(32)
	ctx := t.Context()

	var processed atomic.Int32
	if err := bus.Subscribe(ctx, events.StreamAgentEvents, "drain_consumer", events.SubjectActionRecorded, func(_ context.Context, _ events.Message) error {
		time.Sleep(2 * time.Millisecond)
		processed.Add(1)
		return nil
	}); err != nil {
		t.Fatalf("subscribe: %v", err)
	}

	const total = 10
	for range total {
		if err := bus.Publish(ctx, events.SubjectActionRecorded, events.Message{Data: []byte(`{}`)}); err != nil {
			t.Fatalf("publish: %v", err)
		}
	}

	if err := bus.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Closing twice is a safe no-op.
	if err := bus.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}

	if got := processed.Load(); got != total {
		t.Fatalf("expected Close() to drain all %d buffered messages, processed %d", total, got)
	}

	if err := bus.Publish(ctx, events.SubjectActionRecorded, events.Message{}); !errors.Is(err, events.ErrBusClosed) {
		t.Fatalf("expected ErrBusClosed on publish after Close, got %v", err)
	}
	if err := bus.Subscribe(ctx, events.StreamAgentEvents, "after_close", events.SubjectActionRecorded, func(context.Context, events.Message) error {
		return nil
	}); !errors.Is(err, events.ErrBusClosed) {
		t.Fatalf("expected ErrBusClosed on subscribe after Close, got %v", err)
	}

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseGoroutines+1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}

	t.Fatalf("possible goroutine leak: before=%d after=%d", baseGoroutines, runtime.NumGoroutine())
}

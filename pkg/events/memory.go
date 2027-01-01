package events

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"
)

const (
	defaultMemoryRetryDelay = 25 * time.Millisecond
	maxMemoryRetryDelay     = 1 * time.Second
)

// MemoryOption customizes MemoryBus behavior.
type MemoryOption func(*memoryConfig)

type memoryConfig struct {
	maxDeliver int
	retryDelay time.Duration
}

// WithMemoryMaxDeliver sets the maximum delivery attempts before a failing
// message is routed to DLQ subscribers. Default: DefaultMaxDeliver (5).
func WithMemoryMaxDeliver(n int) MemoryOption {
	return func(c *memoryConfig) {
		if n > 0 {
			c.maxDeliver = n
		}
	}
}

// WithMemoryRetryDelay sets the base delay between in-process retry attempts.
// Default: 25ms.
func WithMemoryRetryDelay(d time.Duration) MemoryOption {
	return func(c *memoryConfig) {
		if d >= 0 {
			c.retryDelay = d
		}
	}
}

type memorySubscription struct {
	key      string
	stream   string
	consumer string
	subject  string
	ch       chan Message
	done     chan struct{}
	doneOnce sync.Once
}

func (s *memorySubscription) markDone() {
	s.doneOnce.Do(func() {
		close(s.done)
	})
}

// MemoryBus is an in-process channel-backed Bus implementation used as the
// fallback when NATS_URL is not configured.
type MemoryBus struct {
	bufferSize int
	maxDeliver int
	retryDelay time.Duration

	mu     sync.RWMutex
	closed bool
	subs   map[string]*memorySubscription
	pubWG  sync.WaitGroup
	subWG  sync.WaitGroup
}

var _ Bus = (*MemoryBus)(nil)

// NewMemoryBus returns a bounded in-process Bus dispatching published messages
// to matching subscribers with retry and DLQ routing semantics matching NATSBus.
func NewMemoryBus(bufferSize int, opts ...MemoryOption) *MemoryBus {
	if bufferSize <= 0 {
		bufferSize = DefaultMemoryBufferSize
	}

	cfg := memoryConfig{
		maxDeliver: DefaultMaxDeliver,
		retryDelay: defaultMemoryRetryDelay,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	return &MemoryBus{
		bufferSize: bufferSize,
		maxDeliver: cfg.maxDeliver,
		retryDelay: cfg.retryDelay,
		subs:       make(map[string]*memorySubscription),
	}
}

// Publish dispatches msg to every active subscriber whose filter pattern
// matches subject. Blocking sends respect ctx cancellation and bus shutdown.
func (b *MemoryBus) Publish(ctx context.Context, subject string, msg Message) error {
	trimmedSubject := strings.TrimSpace(subject)
	if trimmedSubject == "" {
		return errors.New("events: publish subject is required")
	}

	b.mu.RLock()
	if b.closed {
		b.mu.RUnlock()
		return ErrBusClosed
	}

	b.pubWG.Add(1)
	targets := make([]*memorySubscription, 0, len(b.subs))
	for _, sub := range b.subs {
		if matchSubject(sub.subject, trimmedSubject) {
			targets = append(targets, sub)
		}
	}
	b.mu.RUnlock()
	defer b.pubWG.Done()

	if len(targets) == 0 {
		return nil
	}

	prepared := cloneMessageForPublish(ctx, trimmedSubject, msg)
	for i, sub := range targets {
		delivery := prepared
		if i < len(targets)-1 {
			delivery = cloneMessage(prepared)
		}
		select {
		case sub.ch <- delivery:
		case <-sub.done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	return nil
}

// Subscribe registers an in-process consumer on stream/consumer matching
// subject and dispatches messages on a dedicated goroutine until ctx is
// canceled or Close is called.
func (b *MemoryBus) Subscribe(ctx context.Context, stream, consumer, subject string, handler Handler) error {
	trimmedStream := strings.TrimSpace(stream)
	trimmedConsumer := strings.TrimSpace(consumer)
	trimmedSubject := strings.TrimSpace(subject)
	if trimmedStream == "" {
		return errors.New("events: subscribe stream is required")
	}
	if trimmedConsumer == "" {
		return errors.New("events: subscribe consumer is required")
	}
	if trimmedSubject == "" {
		return errors.New("events: subscribe subject is required")
	}
	if handler == nil {
		return errors.New("events: subscribe handler is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	key := trimmedStream + ":" + trimmedConsumer

	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return ErrBusClosed
	}
	if _, exists := b.subs[key]; exists {
		b.mu.Unlock()
		return fmt.Errorf("events: consumer %q on stream %q is already subscribed", trimmedConsumer, trimmedStream)
	}

	sub := &memorySubscription{
		key:      key,
		stream:   trimmedStream,
		consumer: trimmedConsumer,
		subject:  trimmedSubject,
		ch:       make(chan Message, b.bufferSize),
		done:     make(chan struct{}),
	}
	b.subs[key] = sub
	b.subWG.Go(func() {
		b.runSubscriber(ctx, sub, handler)
	})
	b.mu.Unlock()

	return nil
}

// Close stops accepting new publishes, waits for in-flight publishes to finish,
// drains remaining buffered messages on active subscribers, and waits for all
// subscriber goroutines to exit.
func (b *MemoryBus) Close() error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	subs := make([]*memorySubscription, 0, len(b.subs))
	for _, sub := range b.subs {
		subs = append(subs, sub)
	}
	clear(b.subs)
	b.mu.Unlock()

	b.pubWG.Wait()
	for _, sub := range subs {
		close(sub.ch)
	}

	b.subWG.Wait()

	return nil
}

func (b *MemoryBus) runSubscriber(ctx context.Context, sub *memorySubscription, handler Handler) {
	stopAfter := context.AfterFunc(ctx, sub.markDone)
	defer func() {
		stopAfter()
		sub.markDone()

		b.mu.Lock()
		if current, ok := b.subs[sub.key]; ok && current == sub {
			delete(b.subs, sub.key)
		}
		b.mu.Unlock()
	}()

	for {
		select {
		case <-sub.done:
			return
		case msg, ok := <-sub.ch:
			if !ok {
				return
			}
			b.deliverWithRetry(ctx, sub, msg, handler)
		}
	}
}

func (b *MemoryBus) deliverWithRetry(ctx context.Context, sub *memorySubscription, msg Message, handler Handler) {
	msgCtx := withMessageContext(ctx, msg.Headers)

	for attempt := range b.maxDeliver {
		err := handler(msgCtx, msg)
		if err == nil {
			return
		}

		delivered := uint64(attempt + 1)
		if attempt == b.maxDeliver-1 {
			if strings.HasPrefix(msg.Subject, SubjectDLQPrefix) {
				slog.ErrorContext(msgCtx, "dlq event handler failed after max deliveries",
					slog.String("stream", sub.stream),
					slog.String("consumer", sub.consumer),
					slog.String("subject", msg.Subject),
					slog.String("event_id", msg.ID),
					slog.Uint64("delivery_count", delivered),
					slog.Any("error", err),
				)
				return
			}

			b.routeToDLQ(msgCtx, sub, msg, delivered, err)
			return
		}

		slog.WarnContext(msgCtx, "event handler failed, scheduling retry",
			slog.String("stream", sub.stream),
			slog.String("consumer", sub.consumer),
			slog.String("subject", msg.Subject),
			slog.String("event_id", msg.ID),
			slog.Uint64("delivery_count", delivered),
			slog.Any("error", err),
		)

		delay := memoryRetryDelay(b.retryDelay, attempt)
		if delay == 0 {
			if ctx.Err() != nil {
				return
			}
			continue
		}

		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (b *MemoryBus) routeToDLQ(
	ctx context.Context,
	sub *memorySubscription,
	orig Message,
	delivered uint64,
	handlerErr error,
) {
	dlqMsg := buildDLQMessage(sub.stream, sub.consumer, orig, delivered, handlerErr)

	b.mu.RLock()
	if b.closed {
		b.mu.RUnlock()
		slog.WarnContext(ctx, "dropping dlq event because memory bus is closed",
			slog.String("stream", sub.stream),
			slog.String("consumer", sub.consumer),
			slog.String("subject", orig.Subject),
			slog.String("event_id", orig.ID),
		)
		return
	}

	b.pubWG.Add(1)
	targets := make([]*memorySubscription, 0, len(b.subs))
	for _, candidate := range b.subs {
		if candidate != sub && matchSubject(candidate.subject, dlqMsg.Subject) {
			targets = append(targets, candidate)
		}
	}
	b.mu.RUnlock()
	defer b.pubWG.Done()

	for i, target := range targets {
		delivery := dlqMsg
		if i < len(targets)-1 {
			delivery = cloneMessage(dlqMsg)
		}
		select {
		case target.ch <- delivery:
		case <-target.done:
		default:
			slog.ErrorContext(ctx, "dlq subscriber buffer full, dropping event",
				slog.String("dlq_consumer", target.consumer),
				slog.String("subject", orig.Subject),
				slog.String("dlq_subject", dlqMsg.Subject),
				slog.String("event_id", orig.ID),
			)
		}
	}

	slog.WarnContext(ctx, "event routed to dlq",
		slog.String("stream", sub.stream),
		slog.String("consumer", sub.consumer),
		slog.String("subject", orig.Subject),
		slog.String("dlq_subject", dlqMsg.Subject),
		slog.String("event_id", orig.ID),
		slog.Uint64("delivery_count", delivered),
		slog.Any("error", handlerErr),
	)
}

func memoryRetryDelay(base time.Duration, attempt int) time.Duration {
	if base <= 0 {
		return 0
	}
	if attempt >= 30 {
		return maxMemoryRetryDelay
	}

	shift := int64(1) << attempt
	if base > maxMemoryRetryDelay/time.Duration(shift) {
		return maxMemoryRetryDelay
	}

	return min(base*time.Duration(shift), maxMemoryRetryDelay)
}

func matchSubject(pattern, subject string) bool {
	if pattern == "" || subject == "" {
		return false
	}
	if pattern == subject {
		return true
	}

	patTokens := strings.Split(pattern, ".")
	subTokens := strings.Split(subject, ".")

	for i, pat := range patTokens {
		if pat == ">" {
			return i == len(patTokens)-1 && i < len(subTokens)
		}
		if i >= len(subTokens) {
			return false
		}
		if pat != "*" && pat != subTokens[i] {
			return false
		}
	}

	return len(patTokens) == len(subTokens)
}

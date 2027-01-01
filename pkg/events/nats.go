package events

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

const (
	defaultNATSConnectionName = "monitoring"
	defaultEventStreamMaxAge  = 7 * 24 * time.Hour
	defaultDLQStreamMaxAge    = 30 * 24 * time.Hour
)

var defaultConsumerBackoff = []time.Duration{
	1 * time.Second,
	5 * time.Second,
	15 * time.Second,
	60 * time.Second,
}

// NATSOption customizes NATSBus behavior.
type NATSOption func(*natsConfig)

type natsConfig struct {
	maxDeliver int
	ackWait    time.Duration
	connName   string
}

// WithMaxDeliver sets the maximum number of delivery attempts before a failing
// message is routed to the DLQ stream. Default: DefaultMaxDeliver (5).
func WithMaxDeliver(n int) NATSOption {
	return func(c *natsConfig) {
		if n > 0 {
			c.maxDeliver = n
		}
	}
}

// WithAckWait sets how long JetStream waits for an acknowledgement before
// redelivering a message. Default: DefaultAckWait (30s).
func WithAckWait(d time.Duration) NATSOption {
	return func(c *natsConfig) {
		if d > 0 {
			c.ackWait = d
		}
	}
}

// WithConnectionName sets the NATS client connection name reported by the
// server monitoring endpoint.
func WithConnectionName(name string) NATSOption {
	return func(c *natsConfig) {
		if trimmed := strings.TrimSpace(name); trimmed != "" {
			c.connName = trimmed
		}
	}
}

type natsSubscription struct {
	cc jetstream.ConsumeContext
}

// NATSBus implements Bus on top of NATS JetStream with durable consumers,
// backoff retries, and dead-letter queue routing.
type NATSBus struct {
	conn       *nats.Conn
	js         jetstream.JetStream
	maxDeliver int
	ackWait    time.Duration

	stopCtx    context.Context
	stopCancel context.CancelFunc

	mu     sync.RWMutex
	closed bool
	subs   map[*natsSubscription]struct{}
	wg     sync.WaitGroup
}

var _ Bus = (*NATSBus)(nil)

// NewNATSBus connects to natsURL, initializes JetStream, and idempotently
// provisions the AGENT_EVENTS, JOBS_EMAIL, JOBS_WEBHOOK, JOBS_METERING, and DLQ
// streams.
func NewNATSBus(ctx context.Context, natsURL string, opts ...NATSOption) (*NATSBus, error) {
	trimmedURL := strings.TrimSpace(natsURL)
	if trimmedURL == "" {
		return nil, errors.New("events: nats url is required")
	}

	cfg := natsConfig{
		maxDeliver: DefaultMaxDeliver,
		ackWait:    DefaultAckWait,
		connName:   defaultNATSConnectionName,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	stopCtx, stopCancel := context.WithCancel(context.Background())

	conn, err := nats.Connect(
		trimmedURL,
		nats.Name(cfg.connName),
		nats.MaxReconnects(-1),
		nats.DisconnectErrHandler(func(_ *nats.Conn, disconnectErr error) {
			if disconnectErr != nil {
				slog.WarnContext(stopCtx, "nats connection disconnected", slog.Any("error", disconnectErr))
				return
			}
			slog.WarnContext(stopCtx, "nats connection disconnected")
		}),
		nats.ReconnectHandler(func(nc *nats.Conn) {
			slog.InfoContext(stopCtx, "nats connection reconnected", slog.String("url", nc.ConnectedUrlRedacted()))
		}),
		nats.ClosedHandler(func(_ *nats.Conn) {
			slog.InfoContext(stopCtx, "nats connection closed")
		}),
	)
	if err != nil {
		stopCancel()
		return nil, fmt.Errorf("events: connect nats: %w", err)
	}

	js, err := jetstream.New(conn)
	if err != nil {
		stopCancel()
		conn.Close()
		return nil, fmt.Errorf("events: init jetstream: %w", err)
	}

	if err := provisionStreams(ctx, js); err != nil {
		stopCancel()
		conn.Close()
		return nil, err
	}

	return &NATSBus{
		conn:       conn,
		js:         js,
		maxDeliver: cfg.maxDeliver,
		ackWait:    cfg.ackWait,
		stopCtx:    stopCtx,
		stopCancel: stopCancel,
		subs:       make(map[*natsSubscription]struct{}),
	}, nil
}

func provisionStreams(ctx context.Context, js jetstream.JetStream) error {
	specs := []jetstream.StreamConfig{
		{
			Name:      StreamAgentEvents,
			Subjects:  []string{SubjectAgentEventsAll},
			Storage:   jetstream.FileStorage,
			Retention: jetstream.LimitsPolicy,
			MaxAge:    defaultEventStreamMaxAge,
		},
		{
			Name:      StreamJobsEmail,
			Subjects:  []string{SubjectJobsEmailSend},
			Storage:   jetstream.FileStorage,
			Retention: jetstream.WorkQueuePolicy,
			MaxAge:    defaultEventStreamMaxAge,
		},
		{
			Name:      StreamJobsWebhook,
			Subjects:  []string{SubjectJobsWebhookDeliver},
			Storage:   jetstream.FileStorage,
			Retention: jetstream.WorkQueuePolicy,
			MaxAge:    defaultEventStreamMaxAge,
		},
		{
			Name:      StreamJobsMetering,
			Subjects:  []string{SubjectJobsMeteringRecord},
			Storage:   jetstream.FileStorage,
			Retention: jetstream.WorkQueuePolicy,
			MaxAge:    defaultEventStreamMaxAge,
		},
		{
			Name:      StreamDLQ,
			Subjects:  []string{SubjectDLQAll},
			Storage:   jetstream.FileStorage,
			Retention: jetstream.LimitsPolicy,
			MaxAge:    defaultDLQStreamMaxAge,
		},
	}

	for _, spec := range specs {
		if _, err := js.CreateOrUpdateStream(ctx, spec); err != nil {
			return fmt.Errorf("events: provision jetstream stream %s: %w", spec.Name, err)
		}
	}

	return nil
}

// Publish writes msg to subject via JetStream and waits for broker
// acknowledgement.
func (b *NATSBus) Publish(ctx context.Context, subject string, msg Message) error {
	trimmedSubject := strings.TrimSpace(subject)
	if trimmedSubject == "" {
		return errors.New("events: publish subject is required")
	}

	b.mu.RLock()
	closed := b.closed
	b.mu.RUnlock()
	if closed {
		return ErrBusClosed
	}

	prepared := cloneMessageForPublish(ctx, trimmedSubject, msg)
	nmsg := toNATSMsg(prepared)

	if _, err := b.js.PublishMsg(ctx, nmsg); err != nil {
		return fmt.Errorf("events: publish message to %q: %w", trimmedSubject, err)
	}

	return nil
}

// Subscribe creates or updates a durable JetStream consumer on stream filtered
// to subject and dispatches messages to handler until ctx is canceled or Close
// is called. Failed messages retry with backoff up to MaxDeliver before being
// published to the DLQ stream and acknowledged.
func (b *NATSBus) Subscribe(ctx context.Context, stream, consumer, subject string, handler Handler) error {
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

	b.mu.RLock()
	closed := b.closed
	b.mu.RUnlock()
	if closed {
		return ErrBusClosed
	}

	cons, err := b.js.CreateOrUpdateConsumer(ctx, trimmedStream, jetstream.ConsumerConfig{
		Durable:       trimmedConsumer,
		FilterSubject: trimmedSubject,
		AckPolicy:     jetstream.AckExplicitPolicy,
		AckWait:       b.ackWait,
		MaxDeliver:    b.maxDeliver,
		DeliverPolicy: jetstream.DeliverAllPolicy,
		BackOff:       consumerBackoff(b.maxDeliver),
	})
	if err != nil {
		return fmt.Errorf("events: create consumer %q on stream %q: %w", trimmedConsumer, trimmedStream, err)
	}

	subCtx, subCancel := context.WithCancel(b.stopCtx)
	cc, err := cons.Consume(func(jm jetstream.Msg) {
		b.handleMessage(subCtx, trimmedStream, trimmedConsumer, jm, handler)
	})
	if err != nil {
		subCancel()
		return fmt.Errorf("events: consume %q on stream %q: %w", trimmedConsumer, trimmedStream, err)
	}

	sub := &natsSubscription{cc: cc}

	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		subCancel()
		cc.Stop()
		<-cc.Closed()
		return ErrBusClosed
	}
	b.subs[sub] = struct{}{}
	b.wg.Go(func() {
		stopAfter := context.AfterFunc(ctx, func() {
			subCancel()
			cc.Stop()
		})
		defer stopAfter()
		defer subCancel()

		<-cc.Closed()

		b.mu.Lock()
		delete(b.subs, sub)
		b.mu.Unlock()
	})
	b.mu.Unlock()

	return nil
}

// Close drains active JetStream consumers, waits for in-flight message handlers
// to finish, and closes the underlying NATS connection.
func (b *NATSBus) Close() error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	subs := make([]*natsSubscription, 0, len(b.subs))
	for sub := range b.subs {
		subs = append(subs, sub)
	}
	clear(b.subs)
	b.mu.Unlock()

	for _, sub := range subs {
		sub.cc.Drain()
	}

	b.wg.Wait()
	b.stopCancel()
	b.conn.Close()

	return nil
}

func (b *NATSBus) handleMessage(
	subCtx context.Context,
	stream string,
	consumer string,
	jm jetstream.Msg,
	handler Handler,
) {
	msg := fromJetStreamMsg(jm)
	msgCtx := withMessageContext(subCtx, msg.Headers)

	err := handler(msgCtx, msg)
	if err == nil {
		if ackErr := jm.Ack(); ackErr != nil {
			slog.WarnContext(msgCtx, "failed to acknowledge event",
				slog.String("stream", stream),
				slog.String("consumer", consumer),
				slog.String("subject", msg.Subject),
				slog.String("event_id", msg.ID),
				slog.Any("error", ackErr),
			)
		}
		return
	}

	delivered := uint64(1)
	if meta, metaErr := jm.Metadata(); metaErr == nil && meta.NumDelivered > 0 {
		delivered = meta.NumDelivered
	}

	if delivered >= uint64(b.maxDeliver) {
		if strings.HasPrefix(msg.Subject, SubjectDLQPrefix) {
			slog.ErrorContext(msgCtx, "dlq event handler failed after max deliveries",
				slog.String("stream", stream),
				slog.String("consumer", consumer),
				slog.String("subject", msg.Subject),
				slog.String("event_id", msg.ID),
				slog.Uint64("delivery_count", delivered),
				slog.Any("error", err),
			)
			if ackErr := jm.Ack(); ackErr != nil {
				slog.WarnContext(msgCtx, "failed to acknowledge terminal dlq event",
					slog.String("subject", msg.Subject),
					slog.String("event_id", msg.ID),
					slog.Any("error", ackErr),
				)
			}
			return
		}

		dlqCtx, cancel := context.WithTimeout(context.WithoutCancel(msgCtx), dlqPublishTimeout)
		dlqErr := b.publishDLQ(dlqCtx, stream, consumer, msg, delivered, err)
		cancel()

		if dlqErr != nil {
			slog.ErrorContext(msgCtx, "failed to publish event to dlq",
				slog.String("stream", stream),
				slog.String("consumer", consumer),
				slog.String("subject", msg.Subject),
				slog.String("event_id", msg.ID),
				slog.Uint64("delivery_count", delivered),
				slog.Any("error", dlqErr),
			)
			if nakErr := jm.NakWithDelay(defaultConsumerBackoff[0]); nakErr != nil {
				slog.WarnContext(msgCtx, "failed to nack event after dlq failure",
					slog.String("subject", msg.Subject),
					slog.String("event_id", msg.ID),
					slog.Any("error", nakErr),
				)
			}
			return
		}

		slog.WarnContext(msgCtx, "event routed to dlq",
			slog.String("stream", stream),
			slog.String("consumer", consumer),
			slog.String("subject", msg.Subject),
			slog.String("dlq_subject", SubjectToDLQ(msg.Subject)),
			slog.String("event_id", msg.ID),
			slog.Uint64("delivery_count", delivered),
			slog.Any("error", err),
		)
		if ackErr := jm.Ack(); ackErr != nil {
			slog.WarnContext(msgCtx, "failed to acknowledge event after dlq routing",
				slog.String("subject", msg.Subject),
				slog.String("event_id", msg.ID),
				slog.Any("error", ackErr),
			)
		}
		return
	}

	retryDelay := retryDelayForDelivery(delivered)
	slog.WarnContext(msgCtx, "event handler failed, scheduling retry",
		slog.String("stream", stream),
		slog.String("consumer", consumer),
		slog.String("subject", msg.Subject),
		slog.String("event_id", msg.ID),
		slog.Uint64("delivery_count", delivered),
		slog.Duration("retry_delay", retryDelay),
		slog.Any("error", err),
	)
	if nakErr := jm.NakWithDelay(retryDelay); nakErr != nil {
		slog.WarnContext(msgCtx, "failed to nack event for retry",
			slog.String("subject", msg.Subject),
			slog.String("event_id", msg.ID),
			slog.Any("error", nakErr),
		)
	}
}

func (b *NATSBus) publishDLQ(
	ctx context.Context,
	stream string,
	consumer string,
	orig Message,
	delivered uint64,
	handlerErr error,
) error {
	dlqMsg := buildDLQMessage(stream, consumer, orig, delivered, handlerErr)
	if _, err := b.js.PublishMsg(ctx, toNATSMsg(dlqMsg)); err != nil {
		return fmt.Errorf("events: publish dlq message to %q: %w", dlqMsg.Subject, err)
	}

	return nil
}

func consumerBackoff(maxDeliver int) []time.Duration {
	if maxDeliver <= 1 {
		return nil
	}

	return slices.Clone(defaultConsumerBackoff[:min(len(defaultConsumerBackoff), maxDeliver-1)])
}

func retryDelayForDelivery(delivered uint64) time.Duration {
	if len(defaultConsumerBackoff) == 0 {
		return time.Second
	}
	if delivered <= 1 {
		return defaultConsumerBackoff[0]
	}

	idx := min(delivered-1, uint64(len(defaultConsumerBackoff)-1))

	return defaultConsumerBackoff[idx]
}

func toNATSMsg(msg Message) *nats.Msg {
	hdr := nats.Header{}
	for k, v := range msg.Headers {
		hdr.Set(k, v)
	}
	if msg.ID != "" {
		if strings.TrimSpace(hdr.Get(HeaderEventID)) == "" {
			hdr.Set(HeaderEventID, msg.ID)
		}
		hdr.Set(jetstream.MsgIDHeader, msg.ID)
	}

	return &nats.Msg{
		Subject: msg.Subject,
		Header:  hdr,
		Data:    slices.Clone(msg.Data),
	}
}

func fromJetStreamMsg(jm jetstream.Msg) Message {
	var headers map[string]string
	if hdr := jm.Headers(); len(hdr) > 0 {
		headers = make(map[string]string, len(hdr))
		for k, vals := range hdr {
			if len(vals) > 0 {
				headers[k] = vals[0]
			}
		}
	}

	id := ""
	if headers != nil {
		id = strings.TrimSpace(headers[HeaderEventID])
		if id == "" {
			id = strings.TrimSpace(headers[jetstream.MsgIDHeader])
		}
	}

	return Message{
		ID:      id,
		Subject: jm.Subject(),
		Headers: headers,
		Data:    slices.Clone(jm.Data()),
	}
}

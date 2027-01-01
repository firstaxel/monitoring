// Package events defines the asynchronous event bus interface, JetStream stream
// and subject constants, and typed event envelopes backed by NATS JetStream or
// an in-memory fallback.
package events

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/firstaxel/monitoring/pkg/log"
)

// JetStream stream names provisioned by NewNATSBus.
const (
	StreamAgentEvents  = "AGENT_EVENTS"
	StreamJobsEmail    = "JOBS_EMAIL"
	StreamJobsWebhook  = "JOBS_WEBHOOK"
	StreamJobsMetering = "JOBS_METERING"
	StreamDLQ          = "DLQ"
)

// Subject constants for domain events, background jobs, and dead-letter routing.
const (
	SubjectAgentEventsAll    = "agent.events.>"
	SubjectActionRecorded    = "agent.events.action.recorded"
	SubjectRollbackCompleted = "agent.events.rollback.completed"
	SubjectRollbackFailed    = "agent.events.rollback.failed"
	SubjectPolicyUpdated     = "agent.events.policy.updated"
	SubjectRunStarted        = "agent.events.run.started"
	SubjectRunCompleted      = "agent.events.run.completed"
	SubjectQuotaWarning      = "agent.events.quota.warning"
	SubjectAuthInvalidated   = "agent.events.auth.invalidated"

	SubjectJobsEmailSend      = "jobs.email.send"
	SubjectJobsWebhookDeliver = "jobs.webhook.deliver"
	SubjectJobsMeteringRecord = "jobs.metering.record"

	SubjectDLQAll    = "dlq.>"
	SubjectDLQPrefix = "dlq."
)

// Header keys propagated with event messages and dead-letter records.
const (
	HeaderEventID        = "X-Event-ID"
	HeaderOrgID          = "X-Org-ID"
	HeaderRequestID      = "X-Request-ID"
	HeaderTraceParent    = "traceparent"
	HeaderTraceState     = "tracestate"
	HeaderSourceStream   = "X-Source-Stream"
	HeaderSourceSubject  = "X-Source-Subject"
	HeaderSourceConsumer = "X-Source-Consumer"
	HeaderDeliveryCount  = "X-Delivery-Count"
	HeaderLastError      = "X-Last-Error"
	HeaderFailedAt       = "X-Failed-At"
)

// Default delivery and buffering settings.
const (
	DefaultMaxDeliver       = 5
	DefaultAckWait          = 30 * time.Second
	DefaultMemoryBufferSize = 256
)

const dlqPublishTimeout = 5 * time.Second

// ErrBusClosed is returned when publishing or subscribing on a closed Bus.
var ErrBusClosed = errors.New("events: bus is closed")

// Message carries a serialized event payload and metadata across the bus.
type Message struct {
	ID      string
	Subject string
	Headers map[string]string
	Data    []byte
}

// Handler processes a single event message. Returning a non-nil error triggers
// retry up to the configured max-delivery limit before dead-letter routing.
type Handler func(ctx context.Context, msg Message) error

// Bus publishes and consumes asynchronous domain events and background jobs.
type Bus interface {
	Publish(ctx context.Context, subject string, msg Message) error
	Subscribe(ctx context.Context, stream, consumer, subject string, handler Handler) error
	Close() error
}

// Envelope carries common metadata embedded in every typed event payload.
type Envelope struct {
	EventID      string            `json:"event_id"`
	OrgID        string            `json:"org_id"`
	OccurredAt   time.Time         `json:"occurred_at"`
	TraceHeaders map[string]string `json:"trace_headers,omitempty"`
}

// ActionRecordedEvent is published to SubjectActionRecorded when an intercepted
// action is persisted in journal_db.
type ActionRecordedEvent struct {
	Envelope
	RunID          string `json:"run_id"`
	ActionID       string `json:"action_id"`
	SeqNum         int64  `json:"seq_num"`
	ToolName       string `json:"tool_name"`
	Adapter        string `json:"adapter,omitempty"`
	Classification string `json:"classification,omitempty"`
	Status         string `json:"status"`
	PayloadBytes   int64  `json:"payload_bytes,omitempty"`
}

// RollbackEvent is published to SubjectRollbackCompleted or SubjectRollbackFailed
// when a run rollback finishes.
type RollbackEvent struct {
	Envelope
	RunID           string `json:"run_id"`
	Status          string `json:"status"`
	RolledBackCount int    `json:"rolled_back_count"`
	FailedCount     int    `json:"failed_count"`
	SkippedCount    int    `json:"skipped_count"`
	TargetSeq       *int64 `json:"target_seq,omitempty"`
	ErrorMessage    string `json:"error_message,omitempty"`
}

// PolicyUpdatedEvent is published to SubjectPolicyUpdated when an organization's
// policy version changes.
type PolicyUpdatedEvent struct {
	Envelope
	PolicyID  string `json:"policy_id,omitempty"`
	Version   int64  `json:"version"`
	UpdatedBy string `json:"updated_by,omitempty"`
}

// QuotaWarningEvent is published to SubjectQuotaWarning when an organization
// crosses a soft usage threshold (for example 80% or 100%).
type QuotaWarningEvent struct {
	Envelope
	Metric      string    `json:"metric"`
	Current     int64     `json:"current"`
	Limit       int64     `json:"limit"`
	Percent     int       `json:"percent"`
	PeriodStart time.Time `json:"period_start"`
}

// AuthInvalidatedEvent is published to SubjectAuthInvalidated when cached auth,
// membership, or plan quota entries must be evicted across instances.
// Key must hold an opaque identifier or hash, never a plaintext secret or API key.
type AuthInvalidatedEvent struct {
	Envelope
	Kind   string `json:"kind"`
	Key    string `json:"key,omitempty"`
	UserID string `json:"user_id,omitempty"`
}

// EmailJob is published to SubjectJobsEmailSend for asynchronous transactional
// or alert email delivery.
type EmailJob struct {
	Envelope
	To         []string       `json:"to"`
	Subject    string         `json:"subject"`
	Template   string         `json:"template,omitempty"`
	Data       map[string]any `json:"data,omitempty"`
	TextBody   string         `json:"text_body,omitempty"`
	HTMLBody   string         `json:"html_body,omitempty"`
	ChannelID  string         `json:"channel_id,omitempty"`
	DeliveryID string         `json:"delivery_id,omitempty"`
}

// WebhookJob is published to SubjectJobsWebhookDeliver for asynchronous Slack,
// Discord, PagerDuty, or signed webhook delivery.
type WebhookJob struct {
	Envelope
	ChannelID  string          `json:"channel_id,omitempty"`
	DeliveryID string          `json:"delivery_id,omitempty"`
	Kind       string          `json:"kind"`
	EventType  string          `json:"event_type"`
	Payload    json.RawMessage `json:"payload"`
}

// MeteringEvent is published to SubjectJobsMeteringRecord to increment hourly
// organization usage buckets.
type MeteringEvent struct {
	Envelope
	Metric         string    `json:"metric"`
	Delta          int64     `json:"delta"`
	PeriodStart    time.Time `json:"period_start"`
	IdempotencyKey string    `json:"idempotency_key,omitempty"`
}

// NewEnvelope constructs an Envelope with a fresh RFC 4122 v4 UUID event_id,
// UTC occurred_at timestamp, and request trace header propagated from ctx.
func NewEnvelope(ctx context.Context, orgID string) (Envelope, error) {
	eventID, err := newUUID()
	if err != nil {
		return Envelope{}, err
	}

	var headers map[string]string
	if ctx != nil {
		if reqID := log.RequestIDFromContext(ctx); reqID != "" {
			headers = map[string]string{
				HeaderRequestID: reqID,
			}
		}
	}

	return Envelope{
		EventID:      eventID,
		OrgID:        strings.TrimSpace(orgID),
		OccurredAt:   time.Now().UTC(),
		TraceHeaders: headers,
	}, nil
}

// MarshalMessage JSON-encodes payload into a Message carrying env's ID, org ID,
// and trace headers merged with any request ID present on ctx.
func MarshalMessage(ctx context.Context, subject string, env Envelope, payload any) (Message, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return Message{}, fmt.Errorf("events: marshal %q payload: %w", subject, err)
	}

	headers := maps.Clone(env.TraceHeaders)
	if headers == nil {
		headers = make(map[string]string, 2)
	}

	if env.EventID != "" {
		headers[HeaderEventID] = env.EventID
	}
	if env.OrgID != "" {
		headers[HeaderOrgID] = env.OrgID
	}
	if ctx != nil {
		if reqID := log.RequestIDFromContext(ctx); reqID != "" && headers[HeaderRequestID] == "" {
			headers[HeaderRequestID] = reqID
		}
	}

	return Message{
		ID:      env.EventID,
		Subject: subject,
		Headers: headers,
		Data:    data,
	}, nil
}

// SubjectToDLQ maps an original subject to its dead-letter queue subject under
// SubjectDLQPrefix without double-prefixing subjects already in the DLQ.
func SubjectToDLQ(subject string) string {
	trimmed := strings.TrimSpace(subject)
	if strings.HasPrefix(trimmed, SubjectDLQPrefix) {
		return trimmed
	}

	return SubjectDLQPrefix + trimmed
}

func cloneMessageForPublish(ctx context.Context, subject string, msg Message) Message {
	headers := maps.Clone(msg.Headers)
	if headers == nil {
		headers = make(map[string]string, 2)
	}

	id := strings.TrimSpace(msg.ID)
	if id == "" {
		id = strings.TrimSpace(headers[HeaderEventID])
	}
	if id == "" {
		if generated, err := newUUID(); err == nil {
			id = generated
		}
	}
	if id != "" {
		headers[HeaderEventID] = id
	}

	if ctx != nil {
		if reqID := log.RequestIDFromContext(ctx); reqID != "" && headers[HeaderRequestID] == "" {
			headers[HeaderRequestID] = reqID
		}
	}

	return Message{
		ID:      id,
		Subject: subject,
		Headers: headers,
		Data:    slices.Clone(msg.Data),
	}
}

func buildDLQMessage(stream, consumer string, orig Message, delivered uint64, handlerErr error) Message {
	headers := maps.Clone(orig.Headers)
	if headers == nil {
		headers = make(map[string]string, 6)
	}

	if orig.ID != "" {
		headers[HeaderEventID] = orig.ID
	}
	headers[HeaderSourceStream] = stream
	headers[HeaderSourceSubject] = orig.Subject
	headers[HeaderSourceConsumer] = consumer
	headers[HeaderDeliveryCount] = strconv.FormatUint(delivered, 10)
	headers[HeaderFailedAt] = time.Now().UTC().Format(time.RFC3339Nano)
	if handlerErr != nil {
		headers[HeaderLastError] = handlerErr.Error()
	}

	var dlqID string
	if orig.ID != "" {
		dlqID = fmt.Sprintf("%s:%s:%s", orig.ID, stream, consumer)
	} else if generated, err := newUUID(); err == nil {
		dlqID = generated
	}

	return Message{
		ID:      dlqID,
		Subject: SubjectToDLQ(orig.Subject),
		Headers: headers,
		Data:    slices.Clone(orig.Data),
	}
}

func cloneMessage(msg Message) Message {
	return Message{
		ID:      msg.ID,
		Subject: msg.Subject,
		Headers: maps.Clone(msg.Headers),
		Data:    slices.Clone(msg.Data),
	}
}

func withMessageContext(ctx context.Context, headers map[string]string) context.Context {
	if reqID := strings.TrimSpace(headers[HeaderRequestID]); reqID != "" {
		return log.WithRequestID(ctx, reqID)
	}

	return ctx
}

func newUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("events: generate uuid: %w", err)
	}

	// RFC 4122 version 4, variant 10xx.
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80

	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4],
		b[4:6],
		b[6:8],
		b[8:10],
		b[10:16],
	), nil
}

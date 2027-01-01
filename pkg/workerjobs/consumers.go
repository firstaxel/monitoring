// Package workerjobs wires event bus consumers and advisory-locked scheduled
// jobs for the dedicated background worker binary.
package workerjobs

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"strings"
	"time"

	"github.com/firstaxel/monitoring/pkg/billing"
	"github.com/firstaxel/monitoring/pkg/email"
	"github.com/firstaxel/monitoring/pkg/events"
	"github.com/firstaxel/monitoring/pkg/service"
)

// Durable consumer names registered on the event bus streams. Separating
// notification evaluation from metering on AGENT_EVENTS ensures a failure in
// one pipeline never retries or dead-letters the other.
const (
	ConsumerAgentEventsNotify   = "worker_agent_events_notify"
	ConsumerAgentEventsMetering = "worker_agent_events_metering"
	ConsumerJobsEmail           = "worker_jobs_email"
	ConsumerJobsWebhook         = "worker_jobs_webhook"
	ConsumerJobsMetering        = "worker_jobs_metering"
)

// EventEvaluator evaluates domain events against alert rules and enqueues
// outbound notification jobs. *service.NotificationService satisfies it.
type EventEvaluator interface {
	EvaluateEvent(ctx context.Context, msg events.Message) error
}

// NotificationProcessor executes queued email and webhook delivery jobs.
// *service.NotificationService satisfies it.
type NotificationProcessor interface {
	ProcessEmailJob(ctx context.Context, job events.EmailJob) error
	ProcessWebhookJob(ctx context.Context, job events.WebhookJob) error
}

// UsageRecorder persists metered organization usage deltas.
// *service.BillingService satisfies it.
type UsageRecorder interface {
	RecordUsage(ctx context.Context, req service.RecordUsageRequest) error
}

// ConsumerConfig wires event handlers and job processors for
// RegisterConsumers. Nil optional collaborators disable their corresponding
// consumers so self-hosted OSS deployments can run without billing_db or
// notification_db.
type ConsumerConfig struct {
	Bus             events.Bus
	EventEvaluator  EventEvaluator
	Notifications   NotificationProcessor
	EmailSender     email.Sender
	UsageRecorder   UsageRecorder
	MeteringEnabled bool
}

// RegisterConsumers subscribes all enabled durable consumers on cfg.Bus and
// returns their consumer names. Callers should pass a dedicated non-canceled
// context and invoke cfg.Bus.Close() before canceling it so in-flight messages
// drain cleanly during shutdown. If registration fails partway through, the
// caller must cancel ctx and close cfg.Bus to release earlier subscriptions.
func RegisterConsumers(ctx context.Context, cfg ConsumerConfig) ([]string, error) {
	if cfg.Bus == nil {
		return nil, errors.New("workerjobs: event bus is required")
	}
	if cfg.MeteringEnabled && cfg.UsageRecorder == nil {
		return nil, errors.New("workerjobs: usage recorder is required when metering is enabled")
	}

	var registered []string

	if cfg.EventEvaluator != nil {
		if err := cfg.Bus.Subscribe(
			ctx,
			events.StreamAgentEvents,
			ConsumerAgentEventsNotify,
			events.SubjectAgentEventsAll,
			cfg.EventEvaluator.EvaluateEvent,
		); err != nil {
			return registered, fmt.Errorf("subscribe %s: %w", ConsumerAgentEventsNotify, err)
		}

		registered = append(registered, ConsumerAgentEventsNotify)
	}

	if cfg.MeteringEnabled {
		if err := cfg.Bus.Subscribe(
			ctx,
			events.StreamAgentEvents,
			ConsumerAgentEventsMetering,
			events.SubjectActionRecorded,
			newMeteringFanOutHandler(cfg.Bus),
		); err != nil {
			return registered, fmt.Errorf("subscribe %s: %w", ConsumerAgentEventsMetering, err)
		}

		registered = append(registered, ConsumerAgentEventsMetering)
	}

	if cfg.Notifications != nil || cfg.EmailSender != nil {
		if err := cfg.Bus.Subscribe(
			ctx,
			events.StreamJobsEmail,
			ConsumerJobsEmail,
			events.SubjectJobsEmailSend,
			newEmailJobHandler(cfg.Notifications, cfg.EmailSender),
		); err != nil {
			return registered, fmt.Errorf("subscribe %s: %w", ConsumerJobsEmail, err)
		}

		registered = append(registered, ConsumerJobsEmail)
	}

	if cfg.Notifications != nil {
		if err := cfg.Bus.Subscribe(
			ctx,
			events.StreamJobsWebhook,
			ConsumerJobsWebhook,
			events.SubjectJobsWebhookDeliver,
			newWebhookJobHandler(cfg.Notifications),
		); err != nil {
			return registered, fmt.Errorf("subscribe %s: %w", ConsumerJobsWebhook, err)
		}

		registered = append(registered, ConsumerJobsWebhook)
	}

	if cfg.MeteringEnabled {
		if err := cfg.Bus.Subscribe(
			ctx,
			events.StreamJobsMetering,
			ConsumerJobsMetering,
			events.SubjectJobsMeteringRecord,
			newMeteringJobHandler(cfg.UsageRecorder),
		); err != nil {
			return registered, fmt.Errorf("subscribe %s: %w", ConsumerJobsMetering, err)
		}

		registered = append(registered, ConsumerJobsMetering)
	}

	return registered, nil
}

func newMeteringFanOutHandler(bus events.Bus) events.Handler {
	return func(ctx context.Context, msg events.Message) error {
		if msg.Subject != events.SubjectActionRecorded {
			return nil
		}

		var ev events.ActionRecordedEvent
		if err := json.Unmarshal(msg.Data, &ev); err != nil {
			return fmt.Errorf("unmarshal action recorded event: %w", err)
		}

		orgID := strings.TrimSpace(ev.OrgID)
		if orgID == "" {
			orgID = strings.TrimSpace(msg.Headers[events.HeaderOrgID])
		}
		if orgID == "" {
			return errors.New("workerjobs: action recorded event missing org_id")
		}

		baseID := strings.TrimSpace(ev.ActionID)
		if baseID == "" {
			baseID = strings.TrimSpace(ev.EventID)
		}
		if baseID == "" {
			baseID = strings.TrimSpace(msg.ID)
		}
		if baseID == "" {
			return errors.New("workerjobs: action recorded event missing action_id and event_id")
		}

		occurredAt := ev.OccurredAt.UTC()
		if occurredAt.IsZero() {
			occurredAt = time.Now().UTC()
		}
		periodStart := billing.TruncateHourUTC(occurredAt)

		traceHeaders := maps.Clone(ev.TraceHeaders)
		if reqID := strings.TrimSpace(msg.Headers[events.HeaderRequestID]); reqID != "" {
			if traceHeaders == nil {
				traceHeaders = make(map[string]string, 1)
			}
			if traceHeaders[events.HeaderRequestID] == "" {
				traceHeaders[events.HeaderRequestID] = reqID
			}
		}

		if err := publishMeteringEvent(
			ctx,
			bus,
			orgID,
			baseID,
			billing.MetricActionsIntercepted,
			1,
			occurredAt,
			periodStart,
			traceHeaders,
		); err != nil {
			return err
		}

		switch {
		case ev.PayloadBytes > 0:
			if err := publishMeteringEvent(
				ctx,
				bus,
				orgID,
				baseID,
				billing.MetricSnapshotBytes,
				ev.PayloadBytes,
				occurredAt,
				periodStart,
				traceHeaders,
			); err != nil {
				return err
			}
		case ev.PayloadBytes < 0:
			slog.WarnContext(ctx, "ignoring negative payload_bytes on action recorded event",
				slog.String("org_id", orgID),
				slog.String("action_id", baseID),
				slog.Int64("payload_bytes", ev.PayloadBytes),
			)
		}

		return nil
	}
}

func publishMeteringEvent(
	ctx context.Context,
	bus events.Bus,
	orgID string,
	baseID string,
	metric string,
	delta int64,
	occurredAt time.Time,
	periodStart time.Time,
	traceHeaders map[string]string,
) error {
	idempotencyKey := fmt.Sprintf("meter:%s:%s", baseID, metric)
	env := events.Envelope{
		EventID:      deterministicMeteringEventID(idempotencyKey),
		OrgID:        orgID,
		OccurredAt:   occurredAt,
		TraceHeaders: maps.Clone(traceHeaders),
	}

	payload := events.MeteringEvent{
		Envelope:       env,
		Metric:         metric,
		Delta:          delta,
		PeriodStart:    periodStart,
		IdempotencyKey: idempotencyKey,
	}

	outMsg, err := events.MarshalMessage(ctx, events.SubjectJobsMeteringRecord, env, payload)
	if err != nil {
		return fmt.Errorf("marshal metering event %q: %w", metric, err)
	}

	// Deterministic msg.ID ensures JetStream deduplicates retries of the same
	// action/metric pair via Nats-Msg-Id.
	outMsg.ID = idempotencyKey

	if err := bus.Publish(ctx, events.SubjectJobsMeteringRecord, outMsg); err != nil {
		return fmt.Errorf("publish metering event %q: %w", metric, err)
	}

	return nil
}

func newEmailJobHandler(processor NotificationProcessor, sender email.Sender) events.Handler {
	return func(ctx context.Context, msg events.Message) error {
		var job events.EmailJob
		if err := json.Unmarshal(msg.Data, &job); err != nil {
			return fmt.Errorf("unmarshal email job: %w", err)
		}

		if processor != nil {
			return processor.ProcessEmailJob(ctx, job)
		}

		if sender == nil {
			return errors.New("workerjobs: email sender is not configured")
		}

		if strings.TrimSpace(job.DeliveryID) != "" || strings.TrimSpace(job.ChannelID) != "" {
			return errors.New("workerjobs: notification service is required for channel email delivery")
		}

		emailMsg := email.Message{
			To:       job.To,
			Subject:  job.Subject,
			TextBody: job.TextBody,
			HTMLBody: job.HTMLBody,
		}

		if strings.TrimSpace(job.Template) != "" {
			rendered, err := email.RenderMessage(emailMsg, job.Template, job.Data)
			if err != nil {
				return fmt.Errorf("render email template %q: %w", job.Template, err)
			}

			emailMsg = rendered
		}

		if err := sender.Send(ctx, emailMsg); err != nil {
			return fmt.Errorf("send transactional email: %w", err)
		}

		return nil
	}
}

func newWebhookJobHandler(processor NotificationProcessor) events.Handler {
	return func(ctx context.Context, msg events.Message) error {
		var job events.WebhookJob
		if err := json.Unmarshal(msg.Data, &job); err != nil {
			return fmt.Errorf("unmarshal webhook job: %w", err)
		}

		return processor.ProcessWebhookJob(ctx, job)
	}
}

func newMeteringJobHandler(recorder UsageRecorder) events.Handler {
	return func(ctx context.Context, msg events.Message) error {
		var ev events.MeteringEvent
		if err := json.Unmarshal(msg.Data, &ev); err != nil {
			return fmt.Errorf("unmarshal metering event: %w", err)
		}

		return recorder.RecordUsage(ctx, service.RecordUsageRequest{
			OrgID:       ev.OrgID,
			Metric:      ev.Metric,
			Delta:       ev.Delta,
			PeriodStart: ev.PeriodStart,
		})
	}
}

func deterministicMeteringEventID(key string) string {
	sum := sha256.Sum256([]byte("agent-undo:metering:" + key))
	// Format as RFC 4122 version 5, variant 10xx so UUID-typed consumers accept it.
	sum[6] = (sum[6] & 0x0f) | 0x50
	sum[8] = (sum[8] & 0x3f) | 0x80

	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		sum[0:4],
		sum[4:6],
		sum[6:8],
		sum[8:10],
		sum[10:16],
	)
}

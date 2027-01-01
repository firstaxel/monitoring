package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/mail"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	null "github.com/aarondl/null/v9"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/firstaxel/monitoring/pkg/apperr"
	"github.com/firstaxel/monitoring/pkg/db"
	notificationsqlc "github.com/firstaxel/monitoring/pkg/db/notification/sqlc"
	"github.com/firstaxel/monitoring/pkg/email"
	"github.com/firstaxel/monitoring/pkg/events"
	"github.com/firstaxel/monitoring/pkg/netutil"
	"github.com/firstaxel/monitoring/pkg/notify"
	"github.com/firstaxel/monitoring/pkg/secretbox"
)

// Notification channel kinds persisted in notification_db.notification_channels.
const (
	ChannelKindEmail     = "EMAIL"
	ChannelKindSlack     = "SLACK"
	ChannelKindDiscord   = "DISCORD"
	ChannelKindWebhook   = "WEBHOOK"
	ChannelKindPagerDuty = "PAGERDUTY"
)

// Alert rule event types persisted in notification_db.alert_rules.
const (
	AlertEventActionBlocked     = "ACTION_BLOCKED"
	AlertEventRollbackFailed    = "ROLLBACK_FAILED"
	AlertEventRollbackCompleted = "ROLLBACK_COMPLETED"
	AlertEventPolicyUpdated     = "POLICY_UPDATED"
	AlertEventQuotaWarning      = "QUOTA_WARNING"
)

// Notification delivery statuses persisted in notification_db.notification_deliveries.
const (
	DeliveryStatusPending   = "PENDING"
	DeliveryStatusDelivered = "DELIVERED"
	DeliveryStatusFailed    = "FAILED"
)

const (
	defaultDeliveriesLimit = 50
	maxDeliveriesLimit     = 200
	maxChannelNameLen      = 200
	maxChannelConfigBytes  = 16 * 1024
	maxToolPatternLen      = 256
	maxTestMessageLen      = 1000
	maxDeliveryErrorLen    = 500
	testEventType          = "TEST_NOTIFICATION"
)

var (
	validChannelKinds = map[string]bool{
		ChannelKindEmail:     true,
		ChannelKindSlack:     true,
		ChannelKindDiscord:   true,
		ChannelKindWebhook:   true,
		ChannelKindPagerDuty: true,
	}
	validAlertEventTypes = map[string]bool{
		AlertEventActionBlocked:     true,
		AlertEventRollbackFailed:    true,
		AlertEventRollbackCompleted: true,
		AlertEventPolicyUpdated:     true,
		AlertEventQuotaWarning:      true,
	}
	validDeliveryStatuses = map[string]bool{
		DeliveryStatusPending:   true,
		DeliveryStatusDelivered: true,
		DeliveryStatusFailed:    true,
	}
)

// NotificationRepository defines the notification_db data access methods
// required by NotificationService. *notificationdb.DB satisfies this interface.
type NotificationRepository interface {
	notificationsqlc.Querier
	InTx(ctx context.Context, fn func(notificationsqlc.Querier) error) error
}

// NotificationChannel is the redacted view of a notification channel returned
// to callers. Plaintext credentials, webhook paths, and signing secrets are
// never populated on this struct.
type NotificationChannel struct {
	ID               string
	OrgID            string
	Kind             string
	Name             string
	Enabled          bool
	TargetSummary    string
	HasSigningSecret bool
	CreatedAt        time.Time
}

// AlertRule binds an organization event type and tool pattern to a channel.
type AlertRule struct {
	ID          string
	OrgID       string
	ChannelID   string
	EventType   string
	ToolPattern string
	Enabled     bool
	CreatedAt   time.Time
}

// NotificationDelivery records the lifecycle of a queued notification.
type NotificationDelivery struct {
	ID          string
	OrgID       string
	ChannelID   string
	EventID     string
	Status      string
	Attempts    int32
	LastError   *string
	CreatedAt   time.Time
	DeliveredAt *time.Time
}

// CreateChannelRequest carries parameters for creating a notification channel.
type CreateChannelRequest struct {
	OrgID      string
	Kind       string
	Name       string
	ConfigJSON string
	Enabled    *bool
}

// CreateAlertRuleRequest carries parameters for creating an alert rule.
type CreateAlertRuleRequest struct {
	OrgID       string
	ChannelID   string
	EventType   string
	ToolPattern *string
	Enabled     *bool
}

// ListDeliveriesRequest filters delivery history within an organization.
type ListDeliveriesRequest struct {
	OrgID     string
	ChannelID string
	Status    string
	Limit     int32
	Offset    int32
}

// SendTestNotificationRequest triggers a test message on a channel.
type SendTestNotificationRequest struct {
	OrgID     string
	ChannelID string
	Message   string
}

// EmailChannelConfig is the encrypted JSON schema for EMAIL channels.
type EmailChannelConfig struct {
	Recipients []string `json:"recipients"`
}

// SlackChannelConfig is the encrypted JSON schema for SLACK channels.
type SlackChannelConfig struct {
	WebhookURL string `json:"webhook_url"`
}

// DiscordChannelConfig is the encrypted JSON schema for DISCORD channels.
type DiscordChannelConfig struct {
	WebhookURL string `json:"webhook_url"`
}

// WebhookChannelConfig is the encrypted JSON schema for WEBHOOK channels.
type WebhookChannelConfig struct {
	URL     string            `json:"url"`
	Secret  string            `json:"secret"`
	Headers map[string]string `json:"headers,omitempty"`
}

// PagerDutyChannelConfig is the encrypted JSON schema for PAGERDUTY channels.
type PagerDutyChannelConfig struct {
	RoutingKey string `json:"routing_key"`
	EventsURL  string `json:"events_url,omitempty"`
	Source     string `json:"source,omitempty"`
}

// NotificationOption configures optional collaborators on NotificationService.
type NotificationOption func(*NotificationService)

// WithNotificationBus attaches the event bus used to enqueue email and webhook jobs.
func WithNotificationBus(bus events.Bus) NotificationOption {
	return func(s *NotificationService) {
		s.bus = bus
	}
}

// WithNotificationEmailSender attaches the email sender used by ProcessEmailJob.
func WithNotificationEmailSender(sender email.Sender) NotificationOption {
	return func(s *NotificationService) {
		s.emailSender = sender
	}
}

// WithNotificationDispatcher attaches the webhook/chat dispatcher used by ProcessWebhookJob.
func WithNotificationDispatcher(dispatcher notify.Dispatcher) NotificationOption {
	return func(s *NotificationService) {
		s.dispatcher = dispatcher
	}
}

// WithNotificationAllowPrivate controls whether channel URL validation permits
// literal private or loopback IP addresses (matching notify.WithAllowPrivate).
func WithNotificationAllowPrivate(allow bool) NotificationOption {
	return func(s *NotificationService) {
		s.allowPrivate = allow
	}
}

// WithNotificationClock overrides the clock used for event timestamps.
func WithNotificationClock(now func() time.Time) NotificationOption {
	return func(s *NotificationService) {
		if now != nil {
			s.now = now
		}
	}
}

// NotificationService manages encrypted notification channels, alert rules,
// delivery logs, event matching, and worker job execution.
type NotificationService struct {
	repo          NotificationRepository
	encryptionKey []byte
	bus           events.Bus
	emailSender   email.Sender
	dispatcher    notify.Dispatcher
	allowPrivate  bool
	now           func() time.Time
}

// NewNotificationService constructs a NotificationService using the supplied
// 32-byte AES-256 encryption key (see secretbox.ParseKey).
func NewNotificationService(
	repo NotificationRepository,
	encryptionKey []byte,
	opts ...NotificationOption,
) (*NotificationService, error) {
	if repo == nil {
		return nil, errors.New("notification repository is required")
	}

	if len(encryptionKey) != secretbox.KeySize {
		return nil, fmt.Errorf("encryption key must be %d bytes", secretbox.KeySize)
	}

	svc := &NotificationService{
		repo:          repo,
		encryptionKey: slices.Clone(encryptionKey),
		now:           time.Now,
	}

	for _, opt := range opts {
		if opt != nil {
			opt(svc)
		}
	}

	return svc, nil
}

// CreateChannel validates, encrypts, and stores a new notification channel.
func (s *NotificationService) CreateChannel(ctx context.Context, req CreateChannelRequest) (NotificationChannel, error) {
	orgUUID, err := parseUUID("org_id", req.OrgID)
	if err != nil {
		return NotificationChannel{}, err
	}

	kind := strings.ToUpper(strings.TrimSpace(req.Kind))
	if !validChannelKinds[kind] {
		return NotificationChannel{}, validationError(fmt.Sprintf("unsupported channel kind %q", req.Kind))
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		return NotificationChannel{}, validationError("channel name is required")
	}
	if len(name) > maxChannelNameLen {
		return NotificationChannel{}, validationError(fmt.Sprintf("channel name must not exceed %d characters", maxChannelNameLen))
	}

	canonical, summary, hasSecret, err := s.validateAndNormalizeChannelConfig(kind, req.ConfigJSON)
	if err != nil {
		return NotificationChannel{}, err
	}

	encrypted, err := secretbox.Encrypt(s.encryptionKey, canonical)
	if err != nil {
		return NotificationChannel{}, fmt.Errorf("encrypt notification channel config: %w", err)
	}

	channelID, err := newUUID()
	if err != nil {
		return NotificationChannel{}, err
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	row, err := s.repo.CreateChannel(ctx, notificationsqlc.CreateChannelParams{
		ID:              channelID,
		OrgID:           orgUUID,
		Kind:            kind,
		Name:            name,
		ConfigEncrypted: encrypted,
		Enabled:         enabled,
	})
	if err != nil {
		return NotificationChannel{}, fmt.Errorf("create notification channel: %w", err)
	}

	return NotificationChannel{
		ID:               formatUUID(row.ID),
		OrgID:            formatUUID(row.OrgID),
		Kind:             row.Kind,
		Name:             row.Name,
		Enabled:          row.Enabled,
		TargetSummary:    summary,
		HasSigningSecret: hasSecret,
		CreatedAt:        timestampToTime(row.CreatedAt),
	}, nil
}

// ListChannels returns redacted notification channel metadata for an org.
func (s *NotificationService) ListChannels(ctx context.Context, orgID string) ([]NotificationChannel, error) {
	orgUUID, err := parseUUID("org_id", orgID)
	if err != nil {
		return nil, err
	}

	rows, err := s.repo.ListChannelsByOrg(ctx, orgUUID)
	if err != nil {
		return nil, fmt.Errorf("list notification channels: %w", err)
	}

	out := make([]NotificationChannel, 0, len(rows))
	for _, row := range rows {
		summary, hasSecret := s.summarizeEncryptedConfig(ctx, row)
		out = append(out, NotificationChannel{
			ID:               formatUUID(row.ID),
			OrgID:            formatUUID(row.OrgID),
			Kind:             row.Kind,
			Name:             row.Name,
			Enabled:          row.Enabled,
			TargetSummary:    summary,
			HasSigningSecret: hasSecret,
			CreatedAt:        timestampToTime(row.CreatedAt),
		})
	}

	return out, nil
}

// DeleteChannel deletes a notification channel scoped to orgID.
func (s *NotificationService) DeleteChannel(ctx context.Context, orgID, channelID string) error {
	orgUUID, err := parseUUID("org_id", orgID)
	if err != nil {
		return err
	}

	channelUUID, err := parseUUID("channel_id", channelID)
	if err != nil {
		return err
	}

	deleted, err := s.repo.DeleteChannel(ctx, notificationsqlc.DeleteChannelParams{
		ID:    channelUUID,
		OrgID: orgUUID,
	})
	if err != nil {
		return fmt.Errorf("delete notification channel: %w", err)
	}
	if deleted == 0 {
		return notFoundError("notification channel not found")
	}

	return nil
}

// CreateAlertRule validates and creates an alert rule scoped to orgID.
func (s *NotificationService) CreateAlertRule(ctx context.Context, req CreateAlertRuleRequest) (AlertRule, error) {
	orgUUID, err := parseUUID("org_id", req.OrgID)
	if err != nil {
		return AlertRule{}, err
	}

	channelUUID, err := parseUUID("channel_id", req.ChannelID)
	if err != nil {
		return AlertRule{}, err
	}

	eventType := strings.ToUpper(strings.TrimSpace(req.EventType))
	if !validAlertEventTypes[eventType] {
		return AlertRule{}, validationError(fmt.Sprintf("unsupported event_type %q", req.EventType))
	}

	toolPattern := "*"
	if req.ToolPattern != nil && strings.TrimSpace(*req.ToolPattern) != "" {
		toolPattern = strings.TrimSpace(*req.ToolPattern)
	}
	if len(toolPattern) > maxToolPatternLen {
		return AlertRule{}, validationError(fmt.Sprintf("tool_pattern must not exceed %d characters", maxToolPatternLen))
	}
	if err := validateToolPattern(toolPattern); err != nil {
		return AlertRule{}, validationError(fmt.Sprintf("invalid tool_pattern %q", toolPattern))
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	ruleID, err := newUUID()
	if err != nil {
		return AlertRule{}, err
	}

	var row notificationsqlc.AlertRule
	err = s.repo.InTx(ctx, func(q notificationsqlc.Querier) error {
		if _, getErr := q.GetChannelByIDAndOrg(ctx, notificationsqlc.GetChannelByIDAndOrgParams{
			ID:    channelUUID,
			OrgID: orgUUID,
		}); getErr != nil {
			if db.IsNotFound(getErr) {
				return notFoundError("notification channel not found")
			}

			return fmt.Errorf("lookup notification channel: %w", getErr)
		}

		created, createErr := q.CreateAlertRule(ctx, notificationsqlc.CreateAlertRuleParams{
			ID:          ruleID,
			OrgID:       orgUUID,
			ChannelID:   channelUUID,
			EventType:   eventType,
			ToolPattern: toolPattern,
			Enabled:     enabled,
		})
		if createErr != nil {
			if db.IsForeignKeyViolation(createErr) {
				return notFoundError("notification channel not found")
			}

			return fmt.Errorf("create alert rule: %w", createErr)
		}

		row = created

		return nil
	})
	if err != nil {
		return AlertRule{}, err
	}

	return alertRuleFromRow(row), nil
}

// ListAlertRules returns all alert rules for orgID.
func (s *NotificationService) ListAlertRules(ctx context.Context, orgID string) ([]AlertRule, error) {
	orgUUID, err := parseUUID("org_id", orgID)
	if err != nil {
		return nil, err
	}

	rows, err := s.repo.ListAlertRulesByOrg(ctx, orgUUID)
	if err != nil {
		return nil, fmt.Errorf("list alert rules: %w", err)
	}

	out := make([]AlertRule, 0, len(rows))
	for _, row := range rows {
		out = append(out, alertRuleFromRow(row))
	}

	return out, nil
}

// DeleteAlertRule deletes an alert rule scoped to orgID.
func (s *NotificationService) DeleteAlertRule(ctx context.Context, orgID, ruleID string) error {
	orgUUID, err := parseUUID("org_id", orgID)
	if err != nil {
		return err
	}

	ruleUUID, err := parseUUID("rule_id", ruleID)
	if err != nil {
		return err
	}

	deleted, err := s.repo.DeleteAlertRule(ctx, notificationsqlc.DeleteAlertRuleParams{
		ID:    ruleUUID,
		OrgID: orgUUID,
	})
	if err != nil {
		return fmt.Errorf("delete alert rule: %w", err)
	}
	if deleted == 0 {
		return notFoundError("alert rule not found")
	}

	return nil
}

// ListDeliveries lists notification delivery records for orgID.
func (s *NotificationService) ListDeliveries(ctx context.Context, req ListDeliveriesRequest) ([]NotificationDelivery, error) {
	orgUUID, err := parseUUID("org_id", req.OrgID)
	if err != nil {
		return nil, err
	}

	var channelUUID pgtype.UUID
	if strings.TrimSpace(req.ChannelID) != "" {
		channelUUID, err = parseUUID("channel_id", req.ChannelID)
		if err != nil {
			return nil, err
		}
	}

	var status null.String
	if trimmed := strings.ToUpper(strings.TrimSpace(req.Status)); trimmed != "" {
		if !validDeliveryStatuses[trimmed] {
			return nil, validationError(fmt.Sprintf("unsupported delivery status %q", req.Status))
		}

		status = null.StringFrom(trimmed)
	}

	limit := req.Limit
	if limit <= 0 {
		limit = defaultDeliveriesLimit
	}
	if limit > maxDeliveriesLimit {
		limit = maxDeliveriesLimit
	}

	offset := max(req.Offset, 0)

	rows, err := s.repo.ListDeliveriesByOrg(ctx, notificationsqlc.ListDeliveriesByOrgParams{
		OrgID:       orgUUID,
		ChannelID:   channelUUID,
		Status:      status,
		LimitCount:  limit,
		OffsetCount: offset,
	})
	if err != nil {
		return nil, fmt.Errorf("list notification deliveries: %w", err)
	}

	out := make([]NotificationDelivery, 0, len(rows))
	for _, row := range rows {
		out = append(out, deliveryFromRow(row))
	}

	return out, nil
}

// SendTestNotification creates a PENDING delivery record and enqueues a test
// email or webhook job onto the event bus.
func (s *NotificationService) SendTestNotification(
	ctx context.Context,
	req SendTestNotificationRequest,
) (NotificationDelivery, error) {
	orgUUID, err := parseUUID("org_id", req.OrgID)
	if err != nil {
		return NotificationDelivery{}, err
	}

	channelUUID, err := parseUUID("channel_id", req.ChannelID)
	if err != nil {
		return NotificationDelivery{}, err
	}

	if s.bus == nil {
		return NotificationDelivery{}, apperr.New(http.StatusServiceUnavailable, "notification event bus is not configured", nil)
	}

	channel, err := s.repo.GetChannelByIDAndOrg(ctx, notificationsqlc.GetChannelByIDAndOrgParams{
		ID:    channelUUID,
		OrgID: orgUUID,
	})
	if err != nil {
		if db.IsNotFound(err) {
			return NotificationDelivery{}, notFoundError("notification channel not found")
		}

		return NotificationDelivery{}, fmt.Errorf("lookup notification channel: %w", err)
	}

	plaintext, err := secretbox.Decrypt(s.encryptionKey, channel.ConfigEncrypted)
	if err != nil {
		slog.ErrorContext(ctx, "failed to decrypt notification channel config",
			slog.String("org_id", formatUUID(orgUUID)),
			slog.String("channel_id", formatUUID(channelUUID)),
			slog.String("kind", channel.Kind),
			slog.Any("error", err),
		)

		return NotificationDelivery{}, apperr.New(http.StatusInternalServerError, "notification channel configuration cannot be read", err)
	}

	message := strings.TrimSpace(req.Message)
	if message == "" {
		message = "Test notification from Agent-Undo."
	}
	if len(message) > maxTestMessageLen {
		return NotificationDelivery{}, validationError(fmt.Sprintf("message must not exceed %d characters", maxTestMessageLen))
	}

	eventID, err := newUUID()
	if err != nil {
		return NotificationDelivery{}, err
	}

	event := evaluatedEvent{
		orgID:        orgUUID,
		eventID:      eventID,
		eventType:    testEventType,
		templateName: email.TemplateTest,
		title:        "Test notification",
		summary:      message,
		severity:     notify.SeverityInfo,
		occurredAt:   s.now().UTC(),
		emailData: map[string]any{
			"title":   "Test notification",
			"summary": message,
			"org_id":  formatUUID(orgUUID),
		},
	}

	delivery, err := s.createAndEnqueueDelivery(ctx, channel, plaintext, event)
	if err != nil {
		return NotificationDelivery{}, err
	}

	return deliveryFromRow(delivery), nil
}

// EvaluateEvent inspects an incoming AGENT_EVENTS message, matches enabled
// alert rules by event_type and path.Match tool_pattern, creates delivery
// records, and enqueues JOBS_EMAIL or JOBS_WEBHOOK jobs onto events.Bus.
func (s *NotificationService) EvaluateEvent(ctx context.Context, msg events.Message) error {
	event, matched, err := parseDomainEvent(msg)
	if err != nil {
		return err
	}
	if !matched {
		return nil
	}

	if s.bus == nil {
		return errors.New("notification event bus is not configured")
	}

	rules, err := s.repo.ListEnabledAlertRulesByOrgAndEvent(ctx, notificationsqlc.ListEnabledAlertRulesByOrgAndEventParams{
		OrgID:     event.orgID,
		EventType: event.eventType,
	})
	if err != nil {
		return fmt.Errorf("list enabled alert rules: %w", err)
	}

	if len(rules) == 0 {
		return nil
	}

	seenChannels := make(map[string]bool, len(rules))
	var errs []error

	for _, rule := range rules {
		if !matchesToolPattern(ctx, rule, event.toolName) {
			continue
		}

		channelKey := formatUUID(rule.ChannelID)
		if seenChannels[channelKey] {
			continue
		}
		seenChannels[channelKey] = true

		channel := notificationsqlc.NotificationChannel{
			ID:              rule.ChannelID,
			OrgID:           rule.OrgID,
			Kind:            rule.ChannelKind,
			Name:            rule.ChannelName,
			ConfigEncrypted: rule.ChannelConfigEncrypted,
			Enabled:         true,
		}

		plaintext, decryptErr := secretbox.Decrypt(s.encryptionKey, channel.ConfigEncrypted)
		if decryptErr != nil {
			slog.ErrorContext(ctx, "failed to decrypt notification channel config",
				slog.String("org_id", formatUUID(event.orgID)),
				slog.String("channel_id", channelKey),
				slog.String("kind", channel.Kind),
				slog.Any("error", decryptErr),
			)

			s.recordFailedDelivery(ctx, event.orgID, channel.ID, event.eventID, "failed to decrypt channel configuration")
			errs = append(errs, fmt.Errorf("decrypt channel %s config: %w", channelKey, decryptErr))

			continue
		}

		if _, enqueueErr := s.createAndEnqueueDelivery(ctx, channel, plaintext, event); enqueueErr != nil {
			errs = append(errs, enqueueErr)
		}
	}

	return errors.Join(errs...)
}

// ProcessEmailJob renders and sends an EmailJob via the configured email.Sender
// and records the delivery attempt when OrgID and DeliveryID are present.
func (s *NotificationService) ProcessEmailJob(ctx context.Context, job events.EmailJob) error {
	if s.emailSender == nil {
		return errors.New("notification email sender is not configured")
	}

	recipients := slices.Clone(job.To)
	if len(recipients) == 0 && strings.TrimSpace(job.ChannelID) != "" && strings.TrimSpace(job.OrgID) != "" {
		orgUUID, err := parseUUID("org_id", job.OrgID)
		if err != nil {
			s.tryRecordDeliveryAttempt(ctx, job.OrgID, job.DeliveryID, err)
			return err
		}

		channelUUID, err := parseUUID("channel_id", job.ChannelID)
		if err != nil {
			s.tryRecordDeliveryAttempt(ctx, job.OrgID, job.DeliveryID, err)
			return err
		}

		channel, err := s.repo.GetChannelByIDAndOrg(ctx, notificationsqlc.GetChannelByIDAndOrgParams{
			ID:    channelUUID,
			OrgID: orgUUID,
		})
		if err != nil {
			s.tryRecordDeliveryAttempt(ctx, job.OrgID, job.DeliveryID, err)
			return fmt.Errorf("lookup email notification channel: %w", err)
		}
		if channel.Kind != ChannelKindEmail {
			kindErr := fmt.Errorf("notification channel kind %q is not email", channel.Kind)
			s.tryRecordDeliveryAttempt(ctx, job.OrgID, job.DeliveryID, kindErr)
			return kindErr
		}

		plaintext, err := secretbox.Decrypt(s.encryptionKey, channel.ConfigEncrypted)
		if err != nil {
			s.tryRecordDeliveryAttempt(ctx, job.OrgID, job.DeliveryID, errors.New("failed to decrypt channel configuration"))
			return fmt.Errorf("decrypt email notification channel config: %w", err)
		}

		var emailCfg EmailChannelConfig
		if err := decodeStrictJSON(plaintext, &emailCfg); err != nil {
			s.tryRecordDeliveryAttempt(ctx, job.OrgID, job.DeliveryID, errors.New("invalid channel configuration"))
			return fmt.Errorf("decode email notification channel config: %w", err)
		}

		recipients = emailCfg.Recipients
	}

	msg := email.Message{
		To:       recipients,
		Subject:  job.Subject,
		TextBody: job.TextBody,
		HTMLBody: job.HTMLBody,
	}

	if strings.TrimSpace(job.Template) != "" {
		rendered, err := email.RenderMessage(msg, job.Template, job.Data)
		if err != nil {
			s.tryRecordDeliveryAttempt(ctx, job.OrgID, job.DeliveryID, err)
			return err
		}

		msg = rendered
	}

	sendErr := s.emailSender.Send(ctx, msg)
	s.tryRecordDeliveryAttempt(ctx, job.OrgID, job.DeliveryID, sendErr)

	return sendErr
}

// ProcessWebhookJob loads and decrypts the target channel scoped to job.OrgID,
// dispatches the payload via notify.Dispatcher, and updates notification_deliveries.
func (s *NotificationService) ProcessWebhookJob(ctx context.Context, job events.WebhookJob) error {
	if s.dispatcher == nil {
		return errors.New("notification dispatcher is not configured")
	}

	orgUUID, err := parseUUID("org_id", job.OrgID)
	if err != nil {
		s.tryRecordDeliveryAttempt(ctx, job.OrgID, job.DeliveryID, err)
		return err
	}

	channelUUID, err := parseUUID("channel_id", job.ChannelID)
	if err != nil {
		s.tryRecordDeliveryAttempt(ctx, job.OrgID, job.DeliveryID, err)
		return err
	}

	channel, err := s.repo.GetChannelByIDAndOrg(ctx, notificationsqlc.GetChannelByIDAndOrgParams{
		ID:    channelUUID,
		OrgID: orgUUID,
	})
	if err != nil {
		s.tryRecordDeliveryAttempt(ctx, job.OrgID, job.DeliveryID, errors.New("notification channel not found"))
		return fmt.Errorf("lookup notification channel: %w", err)
	}

	plaintext, err := secretbox.Decrypt(s.encryptionKey, channel.ConfigEncrypted)
	if err != nil {
		s.tryRecordDeliveryAttempt(ctx, job.OrgID, job.DeliveryID, errors.New("failed to decrypt channel configuration"))
		return fmt.Errorf("decrypt notification channel config: %w", err)
	}

	var notification notify.Notification
	if len(bytes.TrimSpace(job.Payload)) > 0 {
		if err := json.Unmarshal(job.Payload, &notification); err != nil {
			s.tryRecordDeliveryAttempt(ctx, job.OrgID, job.DeliveryID, errors.New("invalid webhook job payload"))
			return fmt.Errorf("unmarshal webhook job payload: %w", err)
		}
	}
	if notification.EventID == "" {
		notification.EventID = job.EventID
	}
	if notification.EventType == "" {
		notification.EventType = job.EventType
	}
	if notification.OrgID == "" {
		notification.OrgID = job.OrgID
	}
	if notification.OccurredAt.IsZero() {
		notification.OccurredAt = job.OccurredAt
	}

	dispatchErr := s.dispatchChannel(ctx, channel.Kind, plaintext, notification)
	s.tryRecordDeliveryAttempt(ctx, job.OrgID, job.DeliveryID, dispatchErr)

	return dispatchErr
}

func (s *NotificationService) dispatchChannel(
	ctx context.Context,
	kind string,
	plaintext []byte,
	notification notify.Notification,
) error {
	switch kind {
	case ChannelKindSlack:
		var cfg SlackChannelConfig
		if err := decodeStrictJSON(plaintext, &cfg); err != nil {
			return fmt.Errorf("decode slack channel config: %w", err)
		}

		return s.dispatcher.SendSlack(ctx, notify.SlackConfig{
			WebhookURL: cfg.WebhookURL,
		}, notification)

	case ChannelKindDiscord:
		var cfg DiscordChannelConfig
		if err := decodeStrictJSON(plaintext, &cfg); err != nil {
			return fmt.Errorf("decode discord channel config: %w", err)
		}

		return s.dispatcher.SendDiscord(ctx, notify.DiscordConfig{
			WebhookURL: cfg.WebhookURL,
		}, notification)

	case ChannelKindPagerDuty:
		var cfg PagerDutyChannelConfig
		if err := decodeStrictJSON(plaintext, &cfg); err != nil {
			return fmt.Errorf("decode pagerduty channel config: %w", err)
		}

		return s.dispatcher.SendPagerDuty(ctx, notify.PagerDutyConfig{
			RoutingKey: cfg.RoutingKey,
			EventsURL:  cfg.EventsURL,
			Source:     cfg.Source,
		}, notification)

	case ChannelKindWebhook:
		var cfg WebhookChannelConfig
		if err := decodeStrictJSON(plaintext, &cfg); err != nil {
			return fmt.Errorf("decode webhook channel config: %w", err)
		}

		return s.dispatcher.SendSignedWebhook(ctx, notify.WebhookConfig{
			URL:     cfg.URL,
			Secret:  cfg.Secret,
			Headers: cfg.Headers,
		}, notification)

	default:
		return fmt.Errorf("unsupported webhook channel kind %q", kind)
	}
}

type evaluatedEvent struct {
	orgID        pgtype.UUID
	eventID      pgtype.UUID
	eventType    string
	toolName     string
	runID        string
	actionID     string
	templateName string
	title        string
	summary      string
	severity     string
	occurredAt   time.Time
	emailData    map[string]any
	details      map[string]any
}

func (s *NotificationService) createAndEnqueueDelivery(
	ctx context.Context,
	channel notificationsqlc.NotificationChannel,
	plaintextConfig []byte,
	event evaluatedEvent,
) (notificationsqlc.NotificationDelivery, error) {
	deliveryID, err := newUUID()
	if err != nil {
		return notificationsqlc.NotificationDelivery{}, err
	}

	row, err := s.repo.GetOrCreateDelivery(ctx, notificationsqlc.GetOrCreateDeliveryParams{
		ID:        deliveryID,
		OrgID:     event.orgID,
		ChannelID: channel.ID,
		EventID:   event.eventID,
		Status:    DeliveryStatusPending,
		Attempts:  0,
	})
	if err != nil {
		return notificationsqlc.NotificationDelivery{}, fmt.Errorf("create notification delivery: %w", err)
	}

	delivery := notificationsqlc.NotificationDelivery(row)
	if delivery.Status == DeliveryStatusDelivered {
		return delivery, nil
	}

	deliveryID = delivery.ID
	deliveryIDStr := formatUUID(deliveryID)

	env := events.Envelope{
		EventID:    formatUUID(event.eventID),
		OrgID:      formatUUID(event.orgID),
		OccurredAt: event.occurredAt,
	}

	var (
		subject string
		msg     events.Message
	)
	if channel.Kind == ChannelKindEmail {
		var cfg EmailChannelConfig
		if err := decodeStrictJSON(plaintextConfig, &cfg); err != nil {
			s.markDeliveryEnqueueFailed(ctx, event.orgID, deliveryID, "invalid email channel configuration")
			return notificationsqlc.NotificationDelivery{}, fmt.Errorf("decode email channel config: %w", err)
		}

		rendered, err := email.Render(event.templateName, event.emailData)
		if err != nil {
			s.markDeliveryEnqueueFailed(ctx, event.orgID, deliveryID, "failed to render email template")
			return notificationsqlc.NotificationDelivery{}, err
		}

		job := events.EmailJob{
			Envelope:   env,
			To:         cfg.Recipients,
			Subject:    rendered.Subject,
			Template:   event.templateName,
			Data:       event.emailData,
			ChannelID:  formatUUID(channel.ID),
			DeliveryID: deliveryIDStr,
		}

		subject = events.SubjectJobsEmailSend
		msg, err = events.MarshalMessage(ctx, subject, env, job)
		if err != nil {
			s.markDeliveryEnqueueFailed(ctx, event.orgID, deliveryID, "failed to serialize email job")
			return notificationsqlc.NotificationDelivery{}, err
		}
	} else {
		payload, err := json.Marshal(notify.Notification{
			EventID:    formatUUID(event.eventID),
			EventType:  event.eventType,
			OrgID:      formatUUID(event.orgID),
			Title:      event.title,
			Summary:    event.summary,
			Severity:   event.severity,
			ToolName:   event.toolName,
			RunID:      event.runID,
			ActionID:   event.actionID,
			OccurredAt: event.occurredAt,
			Details:    event.details,
		})
		if err != nil {
			s.markDeliveryEnqueueFailed(ctx, event.orgID, deliveryID, "failed to serialize notification payload")
			return notificationsqlc.NotificationDelivery{}, fmt.Errorf("marshal notification payload: %w", err)
		}

		job := events.WebhookJob{
			Envelope:   env,
			ChannelID:  formatUUID(channel.ID),
			DeliveryID: deliveryIDStr,
			Kind:       channel.Kind,
			EventType:  event.eventType,
			Payload:    payload,
		}

		subject = events.SubjectJobsWebhookDeliver
		msg, err = events.MarshalMessage(ctx, subject, env, job)
		if err != nil {
			s.markDeliveryEnqueueFailed(ctx, event.orgID, deliveryID, "failed to serialize webhook job")
			return notificationsqlc.NotificationDelivery{}, err
		}
	}

	// Use the per-delivery ID as Nats-Msg-Id so fan-out to multiple channels
	// for the same domain event is never deduplicated away, while retries of
	// the same (channel_id, event_id) reuse deliveryID and deduplicate cleanly.
	msg.ID = deliveryIDStr

	if err := s.bus.Publish(ctx, subject, msg); err != nil {
		s.markDeliveryEnqueueFailed(ctx, event.orgID, deliveryID, sanitizeDeliveryError(err))
		return notificationsqlc.NotificationDelivery{}, fmt.Errorf("enqueue %s job: %w", subject, err)
	}

	return delivery, nil
}

func (s *NotificationService) recordFailedDelivery(
	ctx context.Context,
	orgID pgtype.UUID,
	channelID pgtype.UUID,
	eventID pgtype.UUID,
	errMsg string,
) {
	persistCtx, cancel := persistContext(ctx)
	defer cancel()

	deliveryID, err := newUUID()
	if err != nil {
		return
	}

	if _, err := s.repo.UpsertFailedDelivery(persistCtx, notificationsqlc.UpsertFailedDeliveryParams{
		ID:        deliveryID,
		OrgID:     orgID,
		ChannelID: channelID,
		EventID:   eventID,
		LastError: null.StringFrom(truncateText(errMsg, maxDeliveryErrorLen)),
	}); err != nil {
		slog.ErrorContext(ctx, "failed to record failed notification delivery",
			slog.String("org_id", formatUUID(orgID)),
			slog.String("channel_id", formatUUID(channelID)),
			slog.Any("error", err),
		)
	}
}

func (s *NotificationService) markDeliveryEnqueueFailed(
	ctx context.Context,
	orgID pgtype.UUID,
	deliveryID pgtype.UUID,
	errMsg string,
) {
	persistCtx, cancel := persistContext(ctx)
	defer cancel()

	if _, err := s.repo.MarkDeliveryEnqueueFailed(persistCtx, notificationsqlc.MarkDeliveryEnqueueFailedParams{
		ID:        deliveryID,
		OrgID:     orgID,
		LastError: null.StringFrom(truncateText(errMsg, maxDeliveryErrorLen)),
	}); err != nil {
		slog.ErrorContext(ctx, "failed to mark notification delivery enqueue failure",
			slog.String("org_id", formatUUID(orgID)),
			slog.String("delivery_id", formatUUID(deliveryID)),
			slog.Any("error", err),
		)
	}
}

func (s *NotificationService) tryRecordDeliveryAttempt(ctx context.Context, orgID, deliveryID string, deliveryErr error) {
	if strings.TrimSpace(orgID) == "" || strings.TrimSpace(deliveryID) == "" {
		return
	}

	orgUUID, err := parseUUID("org_id", orgID)
	if err != nil {
		return
	}

	deliveryUUID, err := parseUUID("delivery_id", deliveryID)
	if err != nil {
		return
	}

	status := DeliveryStatusDelivered
	var lastError null.String
	if deliveryErr != nil {
		status = DeliveryStatusFailed
		lastError = null.StringFrom(sanitizeDeliveryError(deliveryErr))
	}

	persistCtx, cancel := persistContext(ctx)
	defer cancel()

	if _, err := s.repo.UpdateDeliveryAttempt(persistCtx, notificationsqlc.UpdateDeliveryAttemptParams{
		ID:        deliveryUUID,
		OrgID:     orgUUID,
		Status:    status,
		LastError: lastError,
	}); err != nil {
		slog.ErrorContext(ctx, "failed to update notification delivery attempt",
			slog.String("org_id", orgID),
			slog.String("delivery_id", deliveryID),
			slog.String("status", status),
			slog.Any("error", err),
		)
	}
}

func (s *NotificationService) validateAndNormalizeChannelConfig(
	kind string,
	rawJSON string,
) (canonical []byte, summary string, hasSecret bool, err error) {
	trimmed := strings.TrimSpace(rawJSON)
	if trimmed == "" {
		return nil, "", false, validationError("config_json is required")
	}
	if len(trimmed) > maxChannelConfigBytes {
		return nil, "", false, validationError(fmt.Sprintf("config_json must not exceed %d bytes", maxChannelConfigBytes))
	}

	switch kind {
	case ChannelKindEmail:
		var cfg EmailChannelConfig
		if err := decodeStrictJSON([]byte(trimmed), &cfg); err != nil {
			return nil, "", false, validationError("invalid email channel config")
		}

		recipients, err := normalizeEmailRecipients(cfg.Recipients)
		if err != nil {
			return nil, "", false, err
		}

		cfg.Recipients = recipients
		canonical, err = json.Marshal(cfg)
		if err != nil {
			return nil, "", false, fmt.Errorf("marshal email channel config: %w", err)
		}

		return canonical, maskEmailRecipients(recipients), false, nil

	case ChannelKindSlack:
		var cfg SlackChannelConfig
		if err := decodeStrictJSON([]byte(trimmed), &cfg); err != nil {
			return nil, "", false, validationError("invalid slack channel config")
		}

		targetURL, err := s.validateChannelURL("webhook_url", cfg.WebhookURL)
		if err != nil {
			return nil, "", false, err
		}

		cfg.WebhookURL = targetURL
		canonical, err = json.Marshal(cfg)
		if err != nil {
			return nil, "", false, fmt.Errorf("marshal slack channel config: %w", err)
		}

		return canonical, notify.RedactURL(targetURL), false, nil

	case ChannelKindDiscord:
		var cfg DiscordChannelConfig
		if err := decodeStrictJSON([]byte(trimmed), &cfg); err != nil {
			return nil, "", false, validationError("invalid discord channel config")
		}

		targetURL, err := s.validateChannelURL("webhook_url", cfg.WebhookURL)
		if err != nil {
			return nil, "", false, err
		}

		cfg.WebhookURL = targetURL
		canonical, err = json.Marshal(cfg)
		if err != nil {
			return nil, "", false, fmt.Errorf("marshal discord channel config: %w", err)
		}

		return canonical, notify.RedactURL(targetURL), false, nil

	case ChannelKindWebhook:
		var cfg WebhookChannelConfig
		if err := decodeStrictJSON([]byte(trimmed), &cfg); err != nil {
			return nil, "", false, validationError("invalid webhook channel config")
		}

		targetURL, err := s.validateChannelURL("url", cfg.URL)
		if err != nil {
			return nil, "", false, err
		}

		if strings.TrimSpace(cfg.Secret) == "" {
			return nil, "", false, validationError("webhook signing secret is required")
		}

		headers, err := notify.ValidateWebhookHeaders(cfg.Headers)
		if err != nil {
			return nil, "", false, validationError(err.Error())
		}

		cfg.URL = targetURL
		if len(headers) == 0 {
			cfg.Headers = nil
		} else {
			cfg.Headers = headers
		}
		canonical, err = json.Marshal(cfg)
		if err != nil {
			return nil, "", false, fmt.Errorf("marshal webhook channel config: %w", err)
		}

		return canonical, notify.RedactURL(targetURL), true, nil

	case ChannelKindPagerDuty:
		var cfg PagerDutyChannelConfig
		if err := decodeStrictJSON([]byte(trimmed), &cfg); err != nil {
			return nil, "", false, validationError("invalid pagerduty channel config")
		}

		cfg.RoutingKey = strings.TrimSpace(cfg.RoutingKey)
		if cfg.RoutingKey == "" {
			return nil, "", false, validationError("pagerduty routing_key is required")
		}

		cfg.EventsURL = strings.TrimSpace(cfg.EventsURL)
		if cfg.EventsURL != "" {
			targetURL, err := s.validateChannelURL("events_url", cfg.EventsURL)
			if err != nil {
				return nil, "", false, err
			}

			cfg.EventsURL = targetURL
		}

		cfg.Source = strings.TrimSpace(cfg.Source)
		canonical, err = json.Marshal(cfg)
		if err != nil {
			return nil, "", false, fmt.Errorf("marshal pagerduty channel config: %w", err)
		}

		return canonical, maskPagerDutyConfig(cfg), false, nil

	default:
		return nil, "", false, validationError(fmt.Sprintf("unsupported channel kind %q", kind))
	}
}

func (s *NotificationService) validateChannelURL(field, raw string) (string, error) {
	targetURL, err := notify.ValidateTargetURL(raw)
	if err != nil {
		return "", validationError(fmt.Sprintf("invalid %s", field))
	}

	if !s.allowPrivate {
		parsed, parseErr := url.Parse(targetURL)
		if parseErr != nil {
			return "", validationError(fmt.Sprintf("invalid %s", field))
		}

		if ip, ipErr := netip.ParseAddr(parsed.Hostname()); ipErr == nil {
			if validateErr := netutil.ValidateIP(ip); validateErr != nil {
				return "", validationError(fmt.Sprintf("%s points to a blocked address", field))
			}
		}
	}

	return targetURL, nil
}

func (s *NotificationService) summarizeEncryptedConfig(
	ctx context.Context,
	row notificationsqlc.NotificationChannel,
) (summary string, hasSecret bool) {
	plaintext, err := secretbox.Decrypt(s.encryptionKey, row.ConfigEncrypted)
	if err != nil {
		slog.ErrorContext(ctx, "failed to decrypt notification channel config",
			slog.String("org_id", formatUUID(row.OrgID)),
			slog.String("channel_id", formatUUID(row.ID)),
			slog.String("kind", row.Kind),
			slog.Any("error", err),
		)

		return "[unavailable]", false
	}

	switch row.Kind {
	case ChannelKindEmail:
		var cfg EmailChannelConfig
		if err := decodeStrictJSON(plaintext, &cfg); err != nil {
			return "[unavailable]", false
		}

		return maskEmailRecipients(cfg.Recipients), false

	case ChannelKindSlack:
		var cfg SlackChannelConfig
		if err := decodeStrictJSON(plaintext, &cfg); err != nil {
			return "[unavailable]", false
		}

		return notify.RedactURL(cfg.WebhookURL), false

	case ChannelKindDiscord:
		var cfg DiscordChannelConfig
		if err := decodeStrictJSON(plaintext, &cfg); err != nil {
			return "[unavailable]", false
		}

		return notify.RedactURL(cfg.WebhookURL), false

	case ChannelKindWebhook:
		var cfg WebhookChannelConfig
		if err := decodeStrictJSON(plaintext, &cfg); err != nil {
			return "[unavailable]", false
		}

		return notify.RedactURL(cfg.URL), cfg.Secret != ""

	case ChannelKindPagerDuty:
		var cfg PagerDutyChannelConfig
		if err := decodeStrictJSON(plaintext, &cfg); err != nil {
			return "[unavailable]", false
		}

		return maskPagerDutyConfig(cfg), false

	default:
		return "[unavailable]", false
	}
}

func parseDomainEvent(msg events.Message) (evaluatedEvent, bool, error) {
	switch msg.Subject {
	case events.SubjectActionRecorded:
		var ev events.ActionRecordedEvent
		if err := json.Unmarshal(msg.Data, &ev); err != nil {
			return evaluatedEvent{}, false, fmt.Errorf("unmarshal action recorded event: %w", err)
		}
		if !strings.EqualFold(ev.Status, ActionStatusBlocked) {
			return evaluatedEvent{}, false, nil
		}

		orgID, eventID, err := parseEventEnvelopeIDs(ev.Envelope)
		if err != nil {
			return evaluatedEvent{}, false, err
		}

		summary := fmt.Sprintf("Policy blocked tool %q in run %s.", ev.ToolName, ev.RunID)
		return evaluatedEvent{
			orgID:        orgID,
			eventID:      eventID,
			eventType:    AlertEventActionBlocked,
			toolName:     ev.ToolName,
			runID:        ev.RunID,
			actionID:     ev.ActionID,
			templateName: email.TemplateActionBlocked,
			title:        "Action blocked",
			summary:      summary,
			severity:     notify.SeverityWarning,
			occurredAt:   normalizeEventTime(ev.OccurredAt),
			emailData: map[string]any{
				"event_type": AlertEventActionBlocked,
				"org_id":     formatUUID(orgID),
				"run_id":     ev.RunID,
				"action_id":  ev.ActionID,
				"tool_name":  ev.ToolName,
				"adapter":    ev.Adapter,
				"seq_num":    ev.SeqNum,
			},
			details: map[string]any{
				"adapter":        ev.Adapter,
				"classification": ev.Classification,
				"seq_num":        ev.SeqNum,
				"status":         ev.Status,
			},
		}, true, nil

	case events.SubjectRollbackFailed:
		var ev events.RollbackEvent
		if err := json.Unmarshal(msg.Data, &ev); err != nil {
			return evaluatedEvent{}, false, fmt.Errorf("unmarshal rollback failed event: %w", err)
		}

		orgID, eventID, err := parseEventEnvelopeIDs(ev.Envelope)
		if err != nil {
			return evaluatedEvent{}, false, err
		}

		summary := fmt.Sprintf("Rollback failed for run %s (%d failed, %d rolled back).", ev.RunID, ev.FailedCount, ev.RolledBackCount)
		return evaluatedEvent{
			orgID:        orgID,
			eventID:      eventID,
			eventType:    AlertEventRollbackFailed,
			runID:        ev.RunID,
			templateName: email.TemplateRollbackFailed,
			title:        "Rollback failed",
			summary:      summary,
			severity:     notify.SeverityCritical,
			occurredAt:   normalizeEventTime(ev.OccurredAt),
			emailData: map[string]any{
				"event_type":       AlertEventRollbackFailed,
				"org_id":           formatUUID(orgID),
				"run_id":           ev.RunID,
				"error_message":    ev.ErrorMessage,
				"failed_count":     ev.FailedCount,
				"rolled_back":      ev.RolledBackCount,
				"skipped_count":    ev.SkippedCount,
				"rollback_outcome": ev.Status,
			},
			details: map[string]any{
				"status":            ev.Status,
				"rolled_back_count": ev.RolledBackCount,
				"failed_count":      ev.FailedCount,
				"skipped_count":     ev.SkippedCount,
				"error_message":     ev.ErrorMessage,
			},
		}, true, nil

	case events.SubjectRollbackCompleted:
		var ev events.RollbackEvent
		if err := json.Unmarshal(msg.Data, &ev); err != nil {
			return evaluatedEvent{}, false, fmt.Errorf("unmarshal rollback completed event: %w", err)
		}

		orgID, eventID, err := parseEventEnvelopeIDs(ev.Envelope)
		if err != nil {
			return evaluatedEvent{}, false, err
		}

		summary := fmt.Sprintf("Rollback completed for run %s (%d rolled back, %d skipped).", ev.RunID, ev.RolledBackCount, ev.SkippedCount)
		return evaluatedEvent{
			orgID:        orgID,
			eventID:      eventID,
			eventType:    AlertEventRollbackCompleted,
			runID:        ev.RunID,
			templateName: email.TemplateAlert,
			title:        "Rollback completed",
			summary:      summary,
			severity:     notify.SeverityInfo,
			occurredAt:   normalizeEventTime(ev.OccurredAt),
			emailData: map[string]any{
				"event_type":    AlertEventRollbackCompleted,
				"title":         "Rollback completed",
				"summary":       summary,
				"org_id":        formatUUID(orgID),
				"run_id":        ev.RunID,
				"rolled_back":   ev.RolledBackCount,
				"skipped_count": ev.SkippedCount,
			},
			details: map[string]any{
				"status":            ev.Status,
				"rolled_back_count": ev.RolledBackCount,
				"failed_count":      ev.FailedCount,
				"skipped_count":     ev.SkippedCount,
			},
		}, true, nil

	case events.SubjectPolicyUpdated:
		var ev events.PolicyUpdatedEvent
		if err := json.Unmarshal(msg.Data, &ev); err != nil {
			return evaluatedEvent{}, false, fmt.Errorf("unmarshal policy updated event: %w", err)
		}

		orgID, eventID, err := parseEventEnvelopeIDs(ev.Envelope)
		if err != nil {
			return evaluatedEvent{}, false, err
		}

		summary := fmt.Sprintf("Organization policy updated to version %d.", ev.Version)
		return evaluatedEvent{
			orgID:        orgID,
			eventID:      eventID,
			eventType:    AlertEventPolicyUpdated,
			templateName: email.TemplateAlert,
			title:        "Policy updated",
			summary:      summary,
			severity:     notify.SeverityInfo,
			occurredAt:   normalizeEventTime(ev.OccurredAt),
			emailData: map[string]any{
				"event_type": AlertEventPolicyUpdated,
				"title":      "Policy updated",
				"summary":    summary,
				"org_id":     formatUUID(orgID),
				"policy_id":  ev.PolicyID,
				"version":    ev.Version,
				"updated_by": ev.UpdatedBy,
			},
			details: map[string]any{
				"policy_id":  ev.PolicyID,
				"version":    ev.Version,
				"updated_by": ev.UpdatedBy,
			},
		}, true, nil

	case events.SubjectQuotaWarning:
		var ev events.QuotaWarningEvent
		if err := json.Unmarshal(msg.Data, &ev); err != nil {
			return evaluatedEvent{}, false, fmt.Errorf("unmarshal quota warning event: %w", err)
		}

		orgID, eventID, err := parseEventEnvelopeIDs(ev.Envelope)
		if err != nil {
			return evaluatedEvent{}, false, err
		}

		severity := notify.SeverityWarning
		if ev.Percent >= 100 {
			severity = notify.SeverityCritical
		}

		summary := fmt.Sprintf("Quota metric %q reached %d%% (%d/%d).", ev.Metric, ev.Percent, ev.Current, ev.Limit)
		return evaluatedEvent{
			orgID:        orgID,
			eventID:      eventID,
			eventType:    AlertEventQuotaWarning,
			templateName: email.TemplateQuotaWarning,
			title:        "Quota threshold reached",
			summary:      summary,
			severity:     severity,
			occurredAt:   normalizeEventTime(ev.OccurredAt),
			emailData: map[string]any{
				"event_type": AlertEventQuotaWarning,
				"org_id":     formatUUID(orgID),
				"metric":     ev.Metric,
				"current":    strconv.FormatInt(ev.Current, 10),
				"limit":      strconv.FormatInt(ev.Limit, 10),
				"percent":    strconv.Itoa(ev.Percent),
			},
			details: map[string]any{
				"metric":       ev.Metric,
				"current":      ev.Current,
				"limit":        ev.Limit,
				"percent":      ev.Percent,
				"period_start": ev.PeriodStart.UTC().Format(time.RFC3339),
			},
		}, true, nil

	default:
		return evaluatedEvent{}, false, nil
	}
}

func parseEventEnvelopeIDs(env events.Envelope) (orgID, eventID pgtype.UUID, err error) {
	orgID, err = parseUUID("org_id", env.OrgID)
	if err != nil {
		return pgtype.UUID{}, pgtype.UUID{}, err
	}

	eventID, err = parseUUID("event_id", env.EventID)
	if err != nil {
		return pgtype.UUID{}, pgtype.UUID{}, err
	}

	return orgID, eventID, nil
}

func normalizeEventTime(t time.Time) time.Time {
	if t.IsZero() {
		return time.Now().UTC()
	}

	return t.UTC()
}

// validateToolPattern checks that pattern is syntactically valid for path.Match
// across every segment and character without stopping on the first mismatch.
func validateToolPattern(pattern string) error {
	for i := 0; i < len(pattern); {
		switch pattern[i] {
		case '/', '*', '?':
			i++
		case '\\':
			i++
			if i >= len(pattern) {
				return path.ErrBadPattern
			}
			_, size := utf8.DecodeRuneInString(pattern[i:])
			i += size
		case '[':
			i++
			if i < len(pattern) && pattern[i] == '^' {
				i++
			}
			if err := validatePatternCharClass(pattern, &i); err != nil {
				return err
			}
		default:
			_, size := utf8.DecodeRuneInString(pattern[i:])
			i += size
		}
	}

	return nil
}

func validatePatternCharClass(pattern string, idx *int) error {
	for first := true; *idx < len(pattern); first = false {
		if pattern[*idx] == ']' && !first {
			*idx++
			return nil
		}

		if err := consumePatternClassRune(pattern, idx); err != nil {
			return err
		}

		if *idx < len(pattern) && pattern[*idx] == '-' {
			*idx++
			if err := consumePatternClassRune(pattern, idx); err != nil {
				return err
			}
		}
	}

	return path.ErrBadPattern
}

func consumePatternClassRune(pattern string, idx *int) error {
	if *idx >= len(pattern) {
		return path.ErrBadPattern
	}

	switch pattern[*idx] {
	case '-', ']', '/':
		return path.ErrBadPattern
	case '\\':
		*idx++
		if *idx >= len(pattern) {
			return path.ErrBadPattern
		}
	}

	r, size := utf8.DecodeRuneInString(pattern[*idx:])
	if r == '/' {
		return path.ErrBadPattern
	}
	*idx += size

	return nil
}

func matchesToolPattern(ctx context.Context, rule notificationsqlc.ListEnabledAlertRulesByOrgAndEventRow, toolName string) bool {
	pattern := strings.TrimSpace(rule.ToolPattern)
	if pattern == "" || pattern == "*" {
		return true
	}

	matched, err := path.Match(pattern, toolName)
	if err != nil {
		slog.WarnContext(ctx, "skipping alert rule with invalid tool_pattern",
			slog.String("org_id", formatUUID(rule.OrgID)),
			slog.String("rule_id", formatUUID(rule.ID)),
			slog.String("tool_pattern", pattern),
			slog.Any("error", err),
		)

		return false
	}

	return matched
}

func decodeStrictJSON(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()

	if err := dec.Decode(dst); err != nil {
		return err
	}

	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing json data")
	}

	return nil
}

func normalizeEmailRecipients(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, validationError("email channel requires at least one recipient")
	}

	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" || strings.ContainsAny(trimmed, "\r\n\x00") {
			return nil, validationError("invalid email recipient")
		}

		addr, err := mail.ParseAddress(trimmed)
		if err != nil {
			return nil, validationError(fmt.Sprintf("invalid email recipient %q", trimmed))
		}

		key := strings.ToLower(addr.Address)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, addr.Address)
	}

	return out, nil
}

func maskEmailRecipients(recipients []string) string {
	if len(recipients) == 0 {
		return "[none]"
	}

	first := maskEmail(recipients[0])
	if len(recipients) == 1 {
		return first
	}

	return fmt.Sprintf("%s (+%d)", first, len(recipients)-1)
}

func maskEmail(raw string) string {
	local, domain, ok := strings.Cut(raw, "@")
	if !ok || domain == "" {
		return "***"
	}

	if len(local) <= 1 {
		return "*@" + domain
	}

	return local[:1] + "***@" + domain
}

func maskPagerDutyConfig(cfg PagerDutyChannelConfig) string {
	host := "events.pagerduty.com"
	if cfg.EventsURL != "" {
		if parsed, err := url.Parse(cfg.EventsURL); err == nil && parsed.Host != "" {
			host = parsed.Host
		}
	}

	suffix := "****"
	if len(cfg.RoutingKey) >= 4 {
		suffix = "****" + cfg.RoutingKey[len(cfg.RoutingKey)-4:]
	}

	return host + " (" + suffix + ")"
}

func alertRuleFromRow(row notificationsqlc.AlertRule) AlertRule {
	return AlertRule{
		ID:          formatUUID(row.ID),
		OrgID:       formatUUID(row.OrgID),
		ChannelID:   formatUUID(row.ChannelID),
		EventType:   row.EventType,
		ToolPattern: row.ToolPattern,
		Enabled:     row.Enabled,
		CreatedAt:   timestampToTime(row.CreatedAt),
	}
}

func deliveryFromRow(row notificationsqlc.NotificationDelivery) NotificationDelivery {
	var lastErr *string
	if row.LastError.Valid {
		lastErr = new(row.LastError.String)
	}

	return NotificationDelivery{
		ID:          formatUUID(row.ID),
		OrgID:       formatUUID(row.OrgID),
		ChannelID:   formatUUID(row.ChannelID),
		EventID:     formatUUID(row.EventID),
		Status:      row.Status,
		Attempts:    row.Attempts,
		LastError:   lastErr,
		CreatedAt:   timestampToTime(row.CreatedAt),
		DeliveredAt: timestampToTimePtr(row.DeliveredAt),
	}
}

func sanitizeDeliveryError(err error) string {
	if err == nil {
		return ""
	}

	return truncateText(err.Error(), maxDeliveryErrorLen)
}

func truncateText(s string, maxBytes int) string {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) <= maxBytes {
		return trimmed
	}

	return trimmed[:maxBytes] + "..."
}

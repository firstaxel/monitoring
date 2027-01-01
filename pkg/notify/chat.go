package notify

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	slackProviderName      = "slack"
	discordProviderName    = "discord"
	pagerDutyProviderName  = "pagerduty"
	defaultPagerDutyURL    = "https://events.pagerduty.com/v2/enqueue"
	defaultPagerDutySource = "agent-undo"
	discordColorInfo       = 0x2563EB
	discordColorWarning    = 0xD97706
	discordColorError      = 0xDC2626
	discordColorCritical   = 0x991B1B
)

type slackPayload struct {
	Text   string       `json:"text"`
	Blocks []slackBlock `json:"blocks,omitempty"`
}

type slackBlock struct {
	Type   string      `json:"type"`
	Text   *slackText  `json:"text,omitempty"`
	Fields []slackText `json:"fields,omitempty"`
}

type slackText struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type discordPayload struct {
	Embeds []discordEmbed `json:"embeds"`
}

type discordEmbed struct {
	Title       string         `json:"title"`
	Description string         `json:"description,omitempty"`
	Color       int            `json:"color"`
	Fields      []discordField `json:"fields,omitempty"`
	Timestamp   string         `json:"timestamp,omitempty"`
}

type discordField struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Inline bool   `json:"inline,omitempty"`
}

type pagerDutyPayload struct {
	RoutingKey  string           `json:"routing_key"`
	EventAction string           `json:"event_action"`
	DedupKey    string           `json:"dedup_key,omitempty"`
	Payload     pagerDutyDetails `json:"payload"`
}

type pagerDutyDetails struct {
	Summary       string         `json:"summary"`
	Source        string         `json:"source"`
	Severity      string         `json:"severity"`
	Timestamp     string         `json:"timestamp,omitempty"`
	Component     string         `json:"component,omitempty"`
	CustomDetails map[string]any `json:"custom_details,omitempty"`
}

// SendSlack posts a Block Kit alert payload to a Slack incoming webhook URL.
func (d *HTTPDispatcher) SendSlack(ctx context.Context, cfg SlackConfig, msg Notification) error {
	normalized := d.normalizeNotification(msg)

	fields := []slackText{
		{Type: "mrkdwn", Text: fmt.Sprintf("*Event:*\n%s", normalized.EventType)},
		{Type: "mrkdwn", Text: fmt.Sprintf("*Severity:*\n%s", normalized.Severity)},
	}
	if normalized.ToolName != "" {
		fields = append(fields, slackText{Type: "mrkdwn", Text: fmt.Sprintf("*Tool:*\n`%s`", normalized.ToolName)})
	}
	if normalized.RunID != "" {
		fields = append(fields, slackText{Type: "mrkdwn", Text: fmt.Sprintf("*Run ID:*\n`%s`", normalized.RunID)})
	}
	if normalized.OrgID != "" {
		fields = append(fields, slackText{Type: "mrkdwn", Text: fmt.Sprintf("*Org ID:*\n`%s`", normalized.OrgID)})
	}

	blocks := []slackBlock{
		{
			Type: "header",
			Text: &slackText{Type: "plain_text", Text: normalized.Title},
		},
	}
	if normalized.Summary != "" {
		blocks = append(blocks, slackBlock{
			Type: "section",
			Text: &slackText{Type: "mrkdwn", Text: normalized.Summary},
		})
	}
	blocks = append(blocks, slackBlock{
		Type:   "section",
		Fields: fields,
	})

	fallbackText := normalized.Title
	if normalized.Summary != "" {
		fallbackText = normalized.Title + " — " + normalized.Summary
	}

	payload := slackPayload{
		Text:   fallbackText,
		Blocks: blocks,
	}

	return d.postJSON(ctx, slackProviderName, cfg.WebhookURL, payload, nil)
}

// SendDiscord posts an embedded alert payload to a Discord incoming webhook URL.
func (d *HTTPDispatcher) SendDiscord(ctx context.Context, cfg DiscordConfig, msg Notification) error {
	normalized := d.normalizeNotification(msg)

	fields := make([]discordField, 0, 5)
	if normalized.EventType != "" {
		fields = append(fields, discordField{Name: "Event", Value: normalized.EventType, Inline: true})
	}
	fields = append(fields, discordField{Name: "Severity", Value: normalized.Severity, Inline: true})
	if normalized.ToolName != "" {
		fields = append(fields, discordField{Name: "Tool", Value: normalized.ToolName, Inline: true})
	}
	if normalized.RunID != "" {
		fields = append(fields, discordField{Name: "Run ID", Value: normalized.RunID, Inline: true})
	}
	if normalized.OrgID != "" {
		fields = append(fields, discordField{Name: "Org ID", Value: normalized.OrgID, Inline: true})
	}

	payload := discordPayload{
		Embeds: []discordEmbed{
			{
				Title:       normalized.Title,
				Description: normalized.Summary,
				Color:       discordColor(normalized.Severity),
				Fields:      fields,
				Timestamp:   normalized.OccurredAt.Format(time.RFC3339),
			},
		},
	}

	return d.postJSON(ctx, discordProviderName, cfg.WebhookURL, payload, nil)
}

// SendPagerDuty triggers an incident via the PagerDuty Events API v2.
func (d *HTTPDispatcher) SendPagerDuty(ctx context.Context, cfg PagerDutyConfig, msg Notification) error {
	routingKey := strings.TrimSpace(cfg.RoutingKey)
	if routingKey == "" {
		return fmt.Errorf("%w: %w", errPermanent, errors.New("notify: pagerduty routing key is required"))
	}

	eventsURL := strings.TrimSpace(cfg.EventsURL)
	if eventsURL == "" {
		eventsURL = defaultPagerDutyURL
	}

	source := strings.TrimSpace(cfg.Source)
	if source == "" {
		source = defaultPagerDutySource
	}

	normalized := d.normalizeNotification(msg)
	summary := normalized.Title
	if normalized.Summary != "" {
		summary = normalized.Title + ": " + normalized.Summary
	}

	custom := make(map[string]any, len(normalized.Details)+4)
	for k, v := range normalized.Details {
		custom[k] = v
	}
	if normalized.EventType != "" {
		custom["event_type"] = normalized.EventType
	}
	if normalized.OrgID != "" {
		custom["org_id"] = normalized.OrgID
	}
	if normalized.RunID != "" {
		custom["run_id"] = normalized.RunID
	}
	if normalized.ActionID != "" {
		custom["action_id"] = normalized.ActionID
	}

	payload := pagerDutyPayload{
		RoutingKey:  routingKey,
		EventAction: "trigger",
		DedupKey:    normalized.EventID,
		Payload: pagerDutyDetails{
			Summary:       summary,
			Source:        source,
			Severity:      pagerDutySeverity(normalized.Severity),
			Timestamp:     normalized.OccurredAt.Format(time.RFC3339),
			Component:     normalized.ToolName,
			CustomDetails: custom,
		},
	}

	return d.postJSON(ctx, pagerDutyProviderName, eventsURL, payload, nil)
}

func discordColor(severity string) int {
	switch severity {
	case SeverityCritical:
		return discordColorCritical
	case SeverityError:
		return discordColorError
	case SeverityWarning:
		return discordColorWarning
	default:
		return discordColorInfo
	}
}

func pagerDutySeverity(severity string) string {
	switch severity {
	case SeverityCritical, SeverityError, SeverityWarning, SeverityInfo:
		return severity
	default:
		return SeverityError
	}
}

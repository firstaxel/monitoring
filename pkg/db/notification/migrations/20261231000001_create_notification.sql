-- +goose Up
CREATE TABLE notification_channels (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('EMAIL', 'SLACK', 'DISCORD', 'WEBHOOK', 'PAGERDUTY')),
    name TEXT NOT NULL,
    config_encrypted BYTEA NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE alert_rules (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL,
    channel_id UUID NOT NULL REFERENCES notification_channels (id) ON DELETE CASCADE,
    event_type TEXT NOT NULL CHECK (event_type IN ('ACTION_BLOCKED', 'ROLLBACK_FAILED', 'ROLLBACK_COMPLETED', 'POLICY_UPDATED', 'QUOTA_WARNING')),
    tool_pattern TEXT NOT NULL DEFAULT '*',
    enabled BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE notification_deliveries (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL,
    channel_id UUID NOT NULL REFERENCES notification_channels (id) ON DELETE CASCADE,
    event_id UUID NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('PENDING', 'DELIVERED', 'FAILED')),
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    delivered_at TIMESTAMPTZ,
    CONSTRAINT uq_notification_deliveries_channel_event UNIQUE (channel_id, event_id)
);

CREATE INDEX idx_notification_channels_org_created ON notification_channels (org_id, created_at DESC, id DESC);
CREATE INDEX idx_alert_rules_org_event_enabled ON alert_rules (org_id, event_type) WHERE enabled = true;
CREATE INDEX idx_alert_rules_org_channel ON alert_rules (org_id, channel_id);
CREATE INDEX idx_notification_deliveries_org_created ON notification_deliveries (org_id, created_at DESC, id DESC);
CREATE INDEX idx_notification_deliveries_channel_id ON notification_deliveries (channel_id);
CREATE INDEX idx_notification_deliveries_event_id ON notification_deliveries (event_id);

-- +goose Down
DROP TABLE IF EXISTS notification_deliveries;
DROP TABLE IF EXISTS alert_rules;
DROP TABLE IF EXISTS notification_channels;

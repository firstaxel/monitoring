-- name: CreateChannel :one
INSERT INTO notification_channels (id, org_id, kind, name, config_encrypted, enabled)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING id, org_id, kind, name, config_encrypted, enabled, created_at;

-- name: GetChannelByIDAndOrg :one
SELECT id, org_id, kind, name, config_encrypted, enabled, created_at
FROM notification_channels
WHERE id = $1 AND org_id = $2;

-- name: ListChannelsByOrg :many
SELECT id, org_id, kind, name, config_encrypted, enabled, created_at
FROM notification_channels
WHERE org_id = $1
ORDER BY created_at DESC, id DESC;

-- name: DeleteChannel :execrows
DELETE FROM notification_channels
WHERE id = $1 AND org_id = $2;

-- name: CreateAlertRule :one
INSERT INTO alert_rules (id, org_id, channel_id, event_type, tool_pattern, enabled)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING id, org_id, channel_id, event_type, tool_pattern, enabled, created_at;

-- name: GetAlertRuleByIDAndOrg :one
SELECT id, org_id, channel_id, event_type, tool_pattern, enabled, created_at
FROM alert_rules
WHERE id = $1 AND org_id = $2;

-- name: ListAlertRulesByOrg :many
SELECT id, org_id, channel_id, event_type, tool_pattern, enabled, created_at
FROM alert_rules
WHERE org_id = $1
ORDER BY created_at DESC, id DESC;

-- name: ListEnabledAlertRulesByOrgAndEvent :many
SELECT
    r.id,
    r.org_id,
    r.channel_id,
    r.event_type,
    r.tool_pattern,
    r.enabled,
    r.created_at,
    c.kind AS channel_kind,
    c.name AS channel_name,
    c.config_encrypted AS channel_config_encrypted
FROM alert_rules r
JOIN notification_channels c ON c.id = r.channel_id
WHERE r.org_id = $1
  AND r.event_type = $2
  AND r.enabled = true
  AND c.org_id = $1
  AND c.enabled = true
ORDER BY r.created_at ASC, r.id ASC;

-- name: DeleteAlertRule :execrows
DELETE FROM alert_rules
WHERE id = $1 AND org_id = $2;

-- name: CreateDelivery :one
INSERT INTO notification_deliveries (id, org_id, channel_id, event_id, status, attempts, last_error)
VALUES ($1, $2, $3, $4, $5, $6, $7)
RETURNING id, org_id, channel_id, event_id, status, attempts, last_error, created_at, delivered_at;

-- name: GetOrCreateDelivery :one
WITH inserted AS (
    INSERT INTO notification_deliveries (id, org_id, channel_id, event_id, status, attempts, last_error)
    VALUES ($1, $2, $3, $4, $5, $6, $7)
    ON CONFLICT (channel_id, event_id) DO NOTHING
    RETURNING id, org_id, channel_id, event_id, status, attempts, last_error, created_at, delivered_at
)
SELECT id, org_id, channel_id, event_id, status, attempts, last_error, created_at, delivered_at
FROM inserted
UNION ALL
SELECT id, org_id, channel_id, event_id, status, attempts, last_error, created_at, delivered_at
FROM notification_deliveries
WHERE channel_id = $3 AND event_id = $4 AND org_id = $2
LIMIT 1;

-- name: UpsertFailedDelivery :one
INSERT INTO notification_deliveries (id, org_id, channel_id, event_id, status, attempts, last_error)
VALUES ($1, $2, $3, $4, 'FAILED', 0, sqlc.narg('last_error')::text)
ON CONFLICT (channel_id, event_id) DO UPDATE
SET last_error = EXCLUDED.last_error,
    status = CASE
        WHEN notification_deliveries.status = 'DELIVERED' THEN notification_deliveries.status
        ELSE 'FAILED'
    END
WHERE notification_deliveries.org_id = EXCLUDED.org_id
RETURNING id, org_id, channel_id, event_id, status, attempts, last_error, created_at, delivered_at;

-- name: GetDeliveryByIDAndOrg :one
SELECT id, org_id, channel_id, event_id, status, attempts, last_error, created_at, delivered_at
FROM notification_deliveries
WHERE id = $1 AND org_id = $2;

-- name: ListDeliveriesByOrg :many
SELECT id, org_id, channel_id, event_id, status, attempts, last_error, created_at, delivered_at
FROM notification_deliveries
WHERE org_id = $1
  AND (sqlc.narg('channel_id')::uuid IS NULL OR channel_id = sqlc.narg('channel_id')::uuid)
  AND (sqlc.narg('status')::text IS NULL OR status = sqlc.narg('status')::text)
ORDER BY created_at DESC, id DESC
LIMIT sqlc.arg('limit_count')
OFFSET sqlc.arg('offset_count');

-- name: UpdateDeliveryAttempt :one
UPDATE notification_deliveries
SET status = sqlc.arg('status')::text,
    attempts = attempts + 1,
    last_error = sqlc.narg('last_error')::text,
    delivered_at = CASE
        WHEN sqlc.arg('status')::text = 'DELIVERED' THEN NOW()
        ELSE delivered_at
    END
WHERE id = sqlc.arg('id')
  AND org_id = sqlc.arg('org_id')
RETURNING id, org_id, channel_id, event_id, status, attempts, last_error, created_at, delivered_at;

-- name: MarkDeliveryEnqueueFailed :one
UPDATE notification_deliveries
SET status = 'FAILED',
    last_error = sqlc.narg('last_error')::text
WHERE id = sqlc.arg('id')
  AND org_id = sqlc.arg('org_id')
RETURNING id, org_id, channel_id, event_id, status, attempts, last_error, created_at, delivered_at;

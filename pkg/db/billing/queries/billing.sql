-- name: ListPlans :many
SELECT
    id,
    name,
    stripe_price_id,
    monthly_action_limit,
    retention_days,
    max_members,
    allow_approvals,
    allow_sso,
    created_at
FROM plans
ORDER BY (monthly_action_limit <= 0) ASC, monthly_action_limit ASC, id ASC;

-- name: GetPlanByID :one
SELECT
    id,
    name,
    stripe_price_id,
    monthly_action_limit,
    retention_days,
    max_members,
    allow_approvals,
    allow_sso,
    created_at
FROM plans
WHERE id = $1;

-- name: GetPlanByStripePriceID :one
SELECT
    id,
    name,
    stripe_price_id,
    monthly_action_limit,
    retention_days,
    max_members,
    allow_approvals,
    allow_sso,
    created_at
FROM plans
WHERE stripe_price_id = $1
LIMIT 1;

-- name: GetSubscriptionWithPlanByOrg :one
SELECT
    s.org_id,
    s.stripe_customer_id,
    s.stripe_subscription_id,
    s.plan_id,
    s.status,
    s.current_period_start,
    s.current_period_end,
    s.cancel_at_period_end,
    s.updated_at,
    p.name AS plan_name,
    p.stripe_price_id AS plan_stripe_price_id,
    p.monthly_action_limit AS plan_monthly_action_limit,
    p.retention_days AS plan_retention_days,
    p.max_members AS plan_max_members,
    p.allow_approvals AS plan_allow_approvals,
    p.allow_sso AS plan_allow_sso,
    p.created_at AS plan_created_at
FROM subscriptions s
JOIN plans p ON p.id = s.plan_id
WHERE s.org_id = $1;

-- name: GetSubscriptionByStripeCustomerID :one
SELECT
    org_id,
    stripe_customer_id,
    stripe_subscription_id,
    plan_id,
    status,
    current_period_start,
    current_period_end,
    cancel_at_period_end,
    updated_at
FROM subscriptions
WHERE stripe_customer_id = $1;

-- name: GetSubscriptionByStripeSubscriptionID :one
SELECT
    org_id,
    stripe_customer_id,
    stripe_subscription_id,
    plan_id,
    status,
    current_period_start,
    current_period_end,
    cancel_at_period_end,
    updated_at
FROM subscriptions
WHERE stripe_subscription_id = $1;

-- name: UpsertSubscription :one
INSERT INTO subscriptions (
    org_id,
    stripe_customer_id,
    stripe_subscription_id,
    plan_id,
    status,
    current_period_start,
    current_period_end,
    cancel_at_period_end,
    updated_at
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
ON CONFLICT (org_id) DO UPDATE
SET stripe_customer_id = COALESCE(EXCLUDED.stripe_customer_id, subscriptions.stripe_customer_id),
    stripe_subscription_id = COALESCE(EXCLUDED.stripe_subscription_id, subscriptions.stripe_subscription_id),
    plan_id = EXCLUDED.plan_id,
    status = EXCLUDED.status,
    current_period_start = CASE
        WHEN EXCLUDED.stripe_subscription_id IS NULL
            OR EXCLUDED.stripe_subscription_id IS NOT DISTINCT FROM subscriptions.stripe_subscription_id
            THEN COALESCE(EXCLUDED.current_period_start, subscriptions.current_period_start)
        ELSE EXCLUDED.current_period_start
    END,
    current_period_end = CASE
        WHEN EXCLUDED.stripe_subscription_id IS NULL
            OR EXCLUDED.stripe_subscription_id IS NOT DISTINCT FROM subscriptions.stripe_subscription_id
            THEN COALESCE(EXCLUDED.current_period_end, subscriptions.current_period_end)
        ELSE EXCLUDED.current_period_end
    END,
    cancel_at_period_end = EXCLUDED.cancel_at_period_end,
    updated_at = NOW()
RETURNING
    org_id,
    stripe_customer_id,
    stripe_subscription_id,
    plan_id,
    status,
    current_period_start,
    current_period_end,
    cancel_at_period_end,
    updated_at;

-- name: CancelSubscriptionByOrg :one
UPDATE subscriptions
SET plan_id = 'free',
    status = 'canceled',
    cancel_at_period_end = false,
    updated_at = NOW()
WHERE org_id = $1
RETURNING
    org_id,
    stripe_customer_id,
    stripe_subscription_id,
    plan_id,
    status,
    current_period_start,
    current_period_end,
    cancel_at_period_end,
    updated_at;

-- name: MarkSubscriptionPastDueByStripeSubscriptionID :one
UPDATE subscriptions
SET status = 'past_due',
    updated_at = NOW()
WHERE stripe_subscription_id = $1
  AND status IN ('active', 'trialing')
RETURNING org_id;

-- name: MarkSubscriptionPastDueByStripeCustomerID :one
UPDATE subscriptions
SET status = 'past_due',
    updated_at = NOW()
WHERE stripe_customer_id = $1
  AND status IN ('active', 'trialing')
RETURNING org_id;

-- name: IncrementUsageBucket :one
INSERT INTO usage_buckets (org_id, period_start, metric, count)
VALUES ($1, $2, $3, $4)
ON CONFLICT (org_id, period_start, metric) DO UPDATE
SET count = usage_buckets.count + EXCLUDED.count,
    synced_to_stripe_at = CASE
        WHEN EXCLUDED.count > 0 THEN NULL
        ELSE usage_buckets.synced_to_stripe_at
    END
RETURNING org_id, period_start, metric, count, synced_count, synced_to_stripe_at;

-- name: SumUsageByOrgAndPeriod :many
SELECT
    metric,
    COALESCE(SUM(count), 0)::bigint AS total
FROM usage_buckets
WHERE org_id = $1
  AND period_start >= sqlc.arg('period_start')::timestamptz
  AND period_start < sqlc.arg('period_end')::timestamptz
GROUP BY metric;

-- name: SumUsageMetricByOrgAndPeriod :one
SELECT COALESCE(SUM(count), 0)::bigint AS total
FROM usage_buckets
WHERE org_id = $1
  AND metric = $2
  AND period_start >= sqlc.arg('period_start')::timestamptz
  AND period_start < sqlc.arg('period_end')::timestamptz;

-- name: ListUnsyncedUsageBuckets :many
SELECT
    u.org_id,
    u.period_start,
    u.metric,
    u.count,
    u.synced_count,
    s.stripe_customer_id
FROM usage_buckets u
JOIN subscriptions s ON s.org_id = u.org_id
WHERE u.count > u.synced_count
  AND u.period_start < sqlc.arg('before')::timestamptz
  AND s.stripe_customer_id IS NOT NULL
  AND s.stripe_customer_id <> ''
ORDER BY u.period_start ASC, u.org_id ASC, u.metric ASC
LIMIT sqlc.arg('limit_count');

-- name: MarkUsageBucketSynced :execrows
UPDATE usage_buckets
SET synced_count = synced_count + sqlc.arg('synced_delta')::bigint,
    synced_to_stripe_at = CASE
        WHEN synced_count + sqlc.arg('synced_delta')::bigint >= count THEN NOW()
        ELSE NULL
    END
WHERE org_id = $1
  AND period_start = $2
  AND metric = $3
  AND synced_count = sqlc.arg('expected_synced_count')::bigint;

-- name: RecordStripeEvent :execrows
INSERT INTO stripe_events (event_id, event_type)
VALUES ($1, $2)
ON CONFLICT (event_id) DO NOTHING;

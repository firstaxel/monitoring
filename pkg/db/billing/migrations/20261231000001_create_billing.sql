-- +goose Up
CREATE TABLE plans (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    stripe_price_id TEXT,
    monthly_action_limit BIGINT NOT NULL,
    retention_days INTEGER NOT NULL,
    max_members INTEGER NOT NULL,
    allow_approvals BOOLEAN NOT NULL DEFAULT false,
    allow_sso BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO plans (id, name, stripe_price_id, monthly_action_limit, retention_days, max_members, allow_approvals, allow_sso)
VALUES
    ('free', 'Free', NULL, 1000, 14, 3, false, false),
    ('pro', 'Pro', NULL, 50000, 90, 10, false, false),
    ('team', 'Team', NULL, 250000, 180, 50, true, false),
    ('enterprise', 'Enterprise', NULL, 0, 365, 0, true, true)
ON CONFLICT (id) DO NOTHING;

CREATE TABLE subscriptions (
    org_id UUID PRIMARY KEY,
    stripe_customer_id TEXT UNIQUE,
    stripe_subscription_id TEXT UNIQUE,
    plan_id TEXT NOT NULL REFERENCES plans (id),
    status TEXT NOT NULL CHECK (status IN ('active', 'trialing', 'past_due', 'canceled')),
    current_period_start TIMESTAMPTZ,
    current_period_end TIMESTAMPTZ,
    cancel_at_period_end BOOLEAN NOT NULL DEFAULT false,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE usage_buckets (
    org_id UUID NOT NULL,
    period_start TIMESTAMPTZ NOT NULL,
    metric TEXT NOT NULL CHECK (metric IN ('actions_intercepted', 'snapshot_bytes')),
    count BIGINT NOT NULL DEFAULT 0,
    synced_count BIGINT NOT NULL DEFAULT 0 CHECK (synced_count >= 0),
    synced_to_stripe_at TIMESTAMPTZ,
    PRIMARY KEY (org_id, period_start, metric)
);

CREATE TABLE stripe_events (
    event_id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    processed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_subscriptions_plan_id ON subscriptions (plan_id);
CREATE INDEX idx_usage_buckets_unsynced ON usage_buckets (period_start ASC, org_id, metric)
    WHERE count > synced_count;

-- +goose Down
DROP TABLE IF EXISTS stripe_events;
DROP TABLE IF EXISTS usage_buckets;
DROP TABLE IF EXISTS subscriptions;
DROP TABLE IF EXISTS plans;

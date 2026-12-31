-- +goose Up
CREATE TABLE policies (
    tenant_id UUID PRIMARY KEY,
    config_json JSONB NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE policy_versions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL,
    version INTEGER NOT NULL,
    config_json JSONB NOT NULL,
    change_note TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, version)
);

CREATE INDEX idx_policy_versions_tenant_version ON policy_versions (tenant_id, version DESC);

-- +goose Down
DROP TABLE IF EXISTS policy_versions;
DROP TABLE IF EXISTS policies;

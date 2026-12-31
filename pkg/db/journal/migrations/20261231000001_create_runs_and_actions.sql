-- +goose Up
CREATE TABLE runs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL,
    client_name TEXT NOT NULL,
    target_command TEXT NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT FALSE,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE actions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    run_id UUID NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    seq_num INTEGER NOT NULL,
    tool_name TEXT NOT NULL,
    adapter_name TEXT NOT NULL,
    classification TEXT NOT NULL,
    arguments_json JSONB NOT NULL,
    before_state_json JSONB,
    after_state_json JSONB,
    inverse_plan_json JSONB,
    status TEXT NOT NULL,
    error_message TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    rolled_back_at TIMESTAMPTZ,
    UNIQUE (run_id, seq_num)
);

CREATE INDEX idx_runs_tenant_created ON runs (tenant_id, created_at DESC);
CREATE INDEX idx_actions_run_seq_desc ON actions (run_id, seq_num DESC);

-- +goose Down
DROP TABLE IF EXISTS actions;
DROP TABLE IF EXISTS runs;

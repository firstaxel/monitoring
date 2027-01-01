-- +goose Up
CREATE TABLE policies (
    tenant_id TEXT PRIMARY KEY NOT NULL,
    config_json TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%f', 'now') || '000000Z')
);

CREATE TABLE policy_versions (
    id TEXT PRIMARY KEY NOT NULL,
    tenant_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    config_json TEXT NOT NULL,
    change_note TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%f', 'now') || '000000Z'),
    UNIQUE (tenant_id, version)
);

CREATE TABLE runs (
    id TEXT PRIMARY KEY NOT NULL,
    tenant_id TEXT NOT NULL,
    client_name TEXT NOT NULL,
    target_command TEXT NOT NULL,
    dry_run INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%f', 'now') || '000000Z')
);

CREATE TABLE actions (
    id TEXT PRIMARY KEY NOT NULL,
    run_id TEXT NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    seq_num INTEGER NOT NULL,
    tool_name TEXT NOT NULL,
    adapter_name TEXT NOT NULL,
    classification TEXT NOT NULL,
    arguments_json TEXT NOT NULL,
    before_state_json TEXT,
    after_state_json TEXT,
    inverse_plan_json TEXT,
    status TEXT NOT NULL,
    error_message TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%f', 'now') || '000000Z'),
    rolled_back_at TEXT,
    UNIQUE (run_id, seq_num)
);

CREATE TABLE advisory_locks (
    lock_key INTEGER PRIMARY KEY NOT NULL,
    owner_id TEXT NOT NULL,
    acquired_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE INDEX idx_policy_versions_tenant_version ON policy_versions (tenant_id, version DESC);
CREATE INDEX idx_runs_tenant_created ON runs (tenant_id, created_at DESC);
CREATE INDEX idx_actions_run_seq_desc ON actions (run_id, seq_num DESC);

-- +goose Down
DROP TABLE IF EXISTS advisory_locks;
DROP TABLE IF EXISTS actions;
DROP TABLE IF EXISTS runs;
DROP TABLE IF EXISTS policy_versions;
DROP TABLE IF EXISTS policies;

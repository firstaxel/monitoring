-- +goose Up
CREATE TABLE rollback_leases (
    lease_id TEXT PRIMARY KEY NOT NULL,
    run_id TEXT NOT NULL UNIQUE REFERENCES runs (id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL,
    target_seq INTEGER,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%f', 'now') || '000000Z')
);

CREATE INDEX idx_rollback_leases_expires_at ON rollback_leases (expires_at);

-- +goose Down
DROP INDEX IF EXISTS idx_rollback_leases_expires_at;
DROP TABLE IF EXISTS rollback_leases;

-- +goose Up
CREATE TABLE rollback_leases (
    lease_id UUID PRIMARY KEY,
    run_id UUID NOT NULL UNIQUE REFERENCES runs (id) ON DELETE CASCADE,
    tenant_id UUID NOT NULL,
    target_seq BIGINT,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_rollback_leases_expires_at ON rollback_leases (expires_at);

-- +goose Down
DROP INDEX IF EXISTS idx_rollback_leases_expires_at;
DROP TABLE IF EXISTS rollback_leases;

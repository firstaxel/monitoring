-- +goose Up
CREATE TABLE device_auth_codes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    device_code_hash TEXT NOT NULL UNIQUE,
    user_code TEXT NOT NULL UNIQUE,
    client_name TEXT NOT NULL DEFAULT 'agent-undo-cli',
    status TEXT NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'CONSUMED', 'DENIED', 'EXPIRED')),
    org_id UUID REFERENCES organizations (id) ON DELETE CASCADE,
    approved_by UUID REFERENCES users (id) ON DELETE SET NULL,
    api_key_id UUID REFERENCES api_keys (id) ON DELETE SET NULL,
    encrypted_api_key BYTEA,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_device_auth_codes_expires_at ON device_auth_codes (expires_at);
CREATE INDEX idx_device_auth_codes_status_expires ON device_auth_codes (status, expires_at);

-- +goose Down
DROP TABLE IF EXISTS device_auth_codes;

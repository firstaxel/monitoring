-- +goose Up
CREATE TABLE connector_secrets (
    org_id UUID NOT NULL,
    name TEXT NOT NULL,
    ciphertext BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (org_id, name)
);

-- +goose Down
DROP TABLE IF EXISTS connector_secrets;

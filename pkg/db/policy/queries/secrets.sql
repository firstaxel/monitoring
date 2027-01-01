-- name: UpsertConnectorSecret :one
INSERT INTO connector_secrets (org_id, name, ciphertext, created_at, updated_at)
VALUES ($1, $2, $3, NOW(), NOW())
ON CONFLICT (org_id, name) DO UPDATE
SET ciphertext = EXCLUDED.ciphertext,
    updated_at = NOW()
RETURNING org_id, name, ciphertext, created_at, updated_at;

-- name: GetConnectorSecret :one
SELECT org_id, name, ciphertext, created_at, updated_at
FROM connector_secrets
WHERE org_id = $1 AND name = $2;

-- name: ListConnectorSecretNames :many
SELECT name
FROM connector_secrets
WHERE org_id = $1
ORDER BY name ASC;

-- name: DeleteConnectorSecret :execrows
DELETE FROM connector_secrets
WHERE org_id = $1 AND name = $2;

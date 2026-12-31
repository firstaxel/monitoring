-- name: GetPolicy :one
SELECT tenant_id, config_json, version, updated_at
FROM policies
WHERE tenant_id = $1;

-- name: UpsertPolicy :one
INSERT INTO policies (tenant_id, config_json, version, updated_at)
VALUES ($1, $2, 1, NOW())
ON CONFLICT (tenant_id) DO UPDATE
SET config_json = EXCLUDED.config_json,
    version = policies.version + 1,
    updated_at = NOW()
RETURNING tenant_id, config_json, version, updated_at;

-- name: InsertPolicyVersion :one
INSERT INTO policy_versions (id, tenant_id, version, config_json, change_note)
VALUES ($1, $2, $3, $4, $5)
RETURNING id, tenant_id, version, config_json, change_note, created_at;

-- name: ListPolicyVersions :many
SELECT id, tenant_id, version, config_json, change_note, created_at
FROM policy_versions
WHERE tenant_id = $1
ORDER BY version DESC;

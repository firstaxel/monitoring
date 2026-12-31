-- name: CreateRun :one
INSERT INTO runs (id, tenant_id, client_name, target_command, dry_run, status)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING id, tenant_id, client_name, target_command, dry_run, status, created_at;

-- name: GetRun :one
SELECT id, tenant_id, client_name, target_command, dry_run, status, created_at
FROM runs
WHERE id = $1 AND tenant_id = $2;

-- name: ListRunsWithCounts :many
SELECT
    r.id,
    r.tenant_id,
    r.client_name,
    r.target_command,
    r.dry_run,
    r.status,
    r.created_at,
    COUNT(a.id) AS total_actions,
    COUNT(a.id) FILTER (WHERE a.classification = 'reversible_write') AS reversible_actions,
    COUNT(a.id) FILTER (WHERE a.status = 'blocked') AS blocked_actions,
    COUNT(a.id) FILTER (WHERE a.status = 'rolled_back') AS rolled_back_actions
FROM runs r
LEFT JOIN actions a ON a.run_id = r.id
WHERE r.tenant_id = $1
GROUP BY r.id
ORDER BY r.created_at DESC
LIMIT $2 OFFSET $3;

-- name: UpdateRunStatus :one
UPDATE runs
SET status = $2
WHERE id = $1 AND tenant_id = $3
RETURNING id, tenant_id, client_name, target_command, dry_run, status, created_at;

-- name: GetDashboardStats :one
SELECT
    COUNT(DISTINCT r.id) FILTER (WHERE r.status = 'active') AS active_runs,
    COUNT(a.id) FILTER (WHERE a.status = 'blocked') AS blocked_actions,
    COUNT(a.id) FILTER (WHERE a.classification = 'reversible_write') AS reversible_writes,
    COUNT(a.id) FILTER (WHERE a.status = 'rolled_back') AS rolled_back_actions
FROM runs r
LEFT JOIN actions a ON a.run_id = r.id
WHERE r.tenant_id = $1;

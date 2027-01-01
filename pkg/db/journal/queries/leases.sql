-- name: DeleteExpiredRollbackLeasesForRun :execrows
DELETE FROM rollback_leases
WHERE run_id = $1 AND expires_at <= $2;

-- name: CreateRollbackLease :one
INSERT INTO rollback_leases (lease_id, run_id, tenant_id, target_seq, expires_at)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (run_id) DO NOTHING
RETURNING lease_id, run_id, tenant_id, target_seq, expires_at, created_at;

-- name: GetActiveRollbackLease :one
SELECT lease_id, run_id, tenant_id, target_seq, expires_at, created_at
FROM rollback_leases
WHERE lease_id = $1
  AND run_id = $2
  AND tenant_id = $3
  AND expires_at > $4;

-- name: ExtendRollbackLease :one
UPDATE rollback_leases
SET expires_at = sqlc.arg('new_expires_at')::timestamptz
WHERE lease_id = $1
  AND run_id = $2
  AND tenant_id = $3
  AND expires_at > sqlc.arg('now')::timestamptz
RETURNING lease_id, run_id, tenant_id, target_seq, expires_at, created_at;

-- name: DeleteRollbackLease :one
DELETE FROM rollback_leases
WHERE lease_id = $1
  AND run_id = $2
  AND tenant_id = $3
  AND expires_at > $4
RETURNING lease_id, run_id, tenant_id, target_seq, expires_at, created_at;

-- name: HasActiveRollbackLeaseForRun :one
SELECT EXISTS (
    SELECT 1
    FROM rollback_leases
    WHERE run_id = $1 AND expires_at > $2
) AS has_active_lease;

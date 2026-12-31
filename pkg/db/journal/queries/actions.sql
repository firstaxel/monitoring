-- name: CreateAction :one
INSERT INTO actions (
    id,
    run_id,
    seq_num,
    tool_name,
    adapter_name,
    classification,
    arguments_json,
    before_state_json,
    after_state_json,
    inverse_plan_json,
    status,
    error_message
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
RETURNING id, run_id, seq_num, tool_name, adapter_name, classification, arguments_json, before_state_json, after_state_json, inverse_plan_json, status, error_message, created_at, rolled_back_at;

-- name: NextActionSeqNum :one
SELECT COALESCE(MAX(seq_num), 0)::INTEGER + 1 AS next_seq_num
FROM actions
WHERE run_id = $1;

-- name: ListActionsByRun :many
SELECT
    id,
    run_id,
    seq_num,
    tool_name,
    adapter_name,
    classification,
    arguments_json,
    before_state_json,
    after_state_json,
    inverse_plan_json,
    status,
    error_message,
    created_at,
    rolled_back_at
FROM actions
WHERE run_id = $1
ORDER BY seq_num ASC;

-- name: ListRollbackCandidates :many
SELECT
    id,
    run_id,
    seq_num,
    tool_name,
    adapter_name,
    classification,
    arguments_json,
    before_state_json,
    after_state_json,
    inverse_plan_json,
    status,
    error_message,
    created_at,
    rolled_back_at
FROM actions
WHERE run_id = $1
  AND status = 'executed'
  AND classification = 'reversible_write'
  AND inverse_plan_json IS NOT NULL
ORDER BY seq_num DESC;

-- name: ListRollbackCandidatesAfterSeq :many
SELECT
    id,
    run_id,
    seq_num,
    tool_name,
    adapter_name,
    classification,
    arguments_json,
    before_state_json,
    after_state_json,
    inverse_plan_json,
    status,
    error_message,
    created_at,
    rolled_back_at
FROM actions
WHERE run_id = $1
  AND seq_num > $2
  AND status = 'executed'
  AND classification = 'reversible_write'
  AND inverse_plan_json IS NOT NULL
ORDER BY seq_num DESC;

-- name: MarkActionRolledBack :one
UPDATE actions
SET status = 'rolled_back',
    rolled_back_at = NOW(),
    error_message = NULL
WHERE id = $1
RETURNING id, run_id, seq_num, tool_name, adapter_name, classification, arguments_json, before_state_json, after_state_json, inverse_plan_json, status, error_message, created_at, rolled_back_at;

-- name: MarkActionRollbackFailed :one
UPDATE actions
SET status = 'rollback_failed',
    error_message = $2
WHERE id = $1
RETURNING id, run_id, seq_num, tool_name, adapter_name, classification, arguments_json, before_state_json, after_state_json, inverse_plan_json, status, error_message, created_at, rolled_back_at;

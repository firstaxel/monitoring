-- +goose Up
ALTER TABLE actions ADD COLUMN snapshots_pruned_at TIMESTAMPTZ;

CREATE INDEX idx_actions_unpruned_created
    ON actions (created_at)
    WHERE snapshots_pruned_at IS NULL
      AND (
          before_state_json IS NOT NULL
          OR after_state_json IS NOT NULL
          OR inverse_plan_json IS NOT NULL
      );

-- +goose Down
DROP INDEX IF EXISTS idx_actions_unpruned_created;
ALTER TABLE actions DROP COLUMN IF EXISTS snapshots_pruned_at;

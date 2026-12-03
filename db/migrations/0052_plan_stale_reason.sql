-- +goose Up
SET LOCAL search_path = codename, pg_catalog;
ALTER TABLE change_plans ADD COLUMN phase_reason text
    CHECK (phase_reason IS NULL OR (phase = 'Stale' AND phase_reason = 'ai-disabled')),
    ADD COLUMN phase_changed_at timestamptz;
GRANT UPDATE (phase_reason, phase_changed_at) ON change_plans TO codename_api;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
ALTER TABLE change_plans DROP COLUMN phase_reason, DROP COLUMN phase_changed_at;

-- +goose Up
SET LOCAL search_path = codename, pg_catalog;
ALTER TABLE placements ADD COLUMN IF NOT EXISTS issued_restart_ordinal seq_no NOT NULL DEFAULT 0;
ALTER TABLE release_target_states
    ADD COLUMN IF NOT EXISTS applied_restart_ordinal seq_no NOT NULL DEFAULT 0
    CHECK (applied_restart_ordinal = 0 OR serving_revision_id IS NOT NULL);
GRANT SELECT (issued_restart_ordinal) ON placements TO codename_signer;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
ALTER TABLE release_target_states DROP COLUMN applied_restart_ordinal;
ALTER TABLE placements DROP COLUMN issued_restart_ordinal;

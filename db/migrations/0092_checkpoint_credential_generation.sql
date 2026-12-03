-- +goose Up
SET LOCAL search_path = codename, pg_catalog;
ALTER TABLE recovery_checkpoint_destinations ADD COLUMN credential_generation seq_no NOT NULL DEFAULT 0;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
ALTER TABLE recovery_checkpoint_destinations DROP COLUMN credential_generation;

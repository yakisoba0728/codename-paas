-- +goose Up
SET LOCAL search_path = codename, pg_catalog;
ALTER TABLE change_plans ADD COLUMN resource_fence seq_no NOT NULL DEFAULT 0;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
ALTER TABLE change_plans DROP COLUMN resource_fence;

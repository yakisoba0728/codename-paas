-- +goose Up
SET LOCAL search_path = codename, pg_catalog;
ALTER TABLE change_plans ADD COLUMN stale_reason text
    CHECK (stale_reason IS NULL OR (phase = 'Stale' AND stale_reason = 'ai-disabled')),
    ADD COLUMN stale_at timestamptz;
GRANT DELETE ON rate_buckets TO codename_api;
GRANT UPDATE (stale_reason, stale_at) ON change_plans TO codename_api;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
ALTER TABLE change_plans DROP COLUMN stale_reason, DROP COLUMN stale_at;
REVOKE DELETE ON rate_buckets FROM codename_api;

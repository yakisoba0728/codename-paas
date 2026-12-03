-- +goose Up
SET LOCAL search_path = codename, pg_catalog;
ALTER TABLE operation_steps ADD COLUMN tailnet_issue_started_at timestamptz;
GRANT UPDATE (tailnet_issue_started_at) ON operation_steps TO codename_worker;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
ALTER TABLE operation_steps DROP COLUMN tailnet_issue_started_at;

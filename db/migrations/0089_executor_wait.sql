-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

ALTER TABLE operations ADD COLUMN executor_wait_count integer NOT NULL DEFAULT 0 CHECK (executor_wait_count BETWEEN 0 AND 8);
GRANT UPDATE (executor_wait_count) ON operations TO codename_worker;
GRANT UPDATE (pending_operation_id, pending_change, pending_exposure_mode, pending_tunnel_id, pending_account_id, updated_at)
    ON routes TO codename_worker;

ALTER TABLE operations NO FORCE ROW LEVEL SECURITY;
UPDATE operations SET failure_class = 'platform_executor_unavailable' WHERE failure_class = 'executor-unavailable';
UPDATE operations SET failure_class = 'external_provider_unavailable' WHERE failure_class = 'provider-unavailable';
ALTER TABLE operations FORCE ROW LEVEL SECURITY;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;

ALTER TABLE operations NO FORCE ROW LEVEL SECURITY;
UPDATE operations SET failure_class = 'executor-unavailable' WHERE failure_class = 'platform_executor_unavailable';
UPDATE operations SET failure_class = 'provider-unavailable' WHERE failure_class = 'external_provider_unavailable';
ALTER TABLE operations FORCE ROW LEVEL SECURITY;

REVOKE UPDATE (pending_operation_id, pending_change, pending_exposure_mode, pending_tunnel_id, pending_account_id, updated_at)
    ON routes FROM codename_worker;
ALTER TABLE operations DROP COLUMN executor_wait_count;

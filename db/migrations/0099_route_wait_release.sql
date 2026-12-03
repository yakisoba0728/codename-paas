-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

REVOKE UPDATE (pending_operation_id, pending_change, pending_exposure_mode, pending_tunnel_id, pending_account_id, updated_at)
    ON routes FROM codename_worker;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;

GRANT UPDATE (pending_operation_id, pending_change, pending_exposure_mode, pending_tunnel_id, pending_account_id, updated_at)
    ON routes TO codename_worker;

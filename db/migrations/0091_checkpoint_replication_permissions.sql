-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

GRANT SELECT ON recovery_checkpoint_entries, recovery_checkpoint_destinations TO codename_worker;
REVOKE SELECT ON recovery_checkpoint_destinations FROM codename_signer, codename_api;
GRANT SELECT (installation_id, verified_at) ON recovery_checkpoint_destinations TO codename_api;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;

-- The synced installation baseline already has these permissions.
GRANT SELECT ON recovery_checkpoint_entries, recovery_checkpoint_destinations TO codename_worker;
REVOKE SELECT ON recovery_checkpoint_destinations FROM codename_signer, codename_api;
GRANT SELECT (installation_id, verified_at) ON recovery_checkpoint_destinations TO codename_api;

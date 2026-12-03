-- +goose Up
SET LOCAL search_path = codename, pg_catalog;
-- Existing installations used the unnumbered host file for generation one.
ALTER TABLE recovery_checkpoint_destinations ADD COLUMN credential_generation generation_no NOT NULL DEFAULT 1;
ALTER TABLE recovery_checkpoint_destinations ALTER COLUMN credential_generation DROP DEFAULT;
REVOKE SELECT ON recovery_checkpoint_destinations FROM codename_worker;
GRANT SELECT (installation_id, endpoint, bucket, org_id, verified_at, credential_generation)
    ON recovery_checkpoint_destinations TO codename_worker;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
REVOKE SELECT (installation_id, endpoint, bucket, org_id, verified_at, credential_generation)
    ON recovery_checkpoint_destinations FROM codename_worker;
GRANT SELECT ON recovery_checkpoint_destinations TO codename_worker;
ALTER TABLE recovery_checkpoint_destinations DROP COLUMN credential_generation;

-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

CREATE POLICY recovery_revoke_once ON secret_versions AS RESTRICTIVE FOR UPDATE TO codename_recovery
    USING (revoked_at IS NULL) WITH CHECK (revoked_at IS NOT NULL);

CREATE POLICY recovery_deactivate_only ON provider_accounts AS RESTRICTIVE FOR UPDATE TO codename_recovery
    USING (true) WITH CHECK (NOT active);

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;

DROP POLICY recovery_deactivate_only ON provider_accounts;
DROP POLICY recovery_revoke_once ON secret_versions;

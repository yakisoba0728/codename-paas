-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

REVOKE ALL ON users, memberships, project_grants FROM codename_recovery;
GRANT SELECT (id, installation_id, disabled_at), UPDATE (disabled_at)
    ON users TO codename_recovery;
GRANT SELECT (org_id, user_id, revoked_at), UPDATE (revoked_at)
    ON memberships TO codename_recovery;
GRANT SELECT (org_id, project_id, user_id, revoked_at), UPDATE (revoked_at)
    ON project_grants TO codename_recovery;

ALTER POLICY scoped_lookup ON users TO codename_api, codename_worker, codename_signer;
CREATE POLICY recovery_user_scope ON users TO codename_recovery
    USING (installation_id = codename.local_installation())
    WITH CHECK (installation_id = codename.local_installation());
CREATE POLICY recovery_user_disable ON users AS RESTRICTIVE FOR UPDATE TO codename_recovery
    USING (true) WITH CHECK (disabled_at IS NOT NULL);
CREATE POLICY recovery_membership_revoke ON memberships AS RESTRICTIVE FOR UPDATE TO codename_recovery
    USING (true) WITH CHECK (revoked_at IS NOT NULL);
CREATE POLICY recovery_grant_revoke ON project_grants AS RESTRICTIVE FOR UPDATE TO codename_recovery
    USING (true) WITH CHECK (revoked_at IS NOT NULL);

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;

DROP POLICY recovery_grant_revoke ON project_grants;
DROP POLICY recovery_membership_revoke ON memberships;
DROP POLICY recovery_user_disable ON users;
DROP POLICY recovery_user_scope ON users;
ALTER POLICY scoped_lookup ON users TO codename_api, codename_worker, codename_signer, codename_recovery;
REVOKE SELECT (id, installation_id, disabled_at), UPDATE (disabled_at)
    ON users FROM codename_recovery;
REVOKE SELECT (org_id, user_id, revoked_at), UPDATE (revoked_at)
    ON memberships FROM codename_recovery;
REVOKE SELECT (org_id, project_id, user_id, revoked_at), UPDATE (revoked_at)
    ON project_grants FROM codename_recovery;

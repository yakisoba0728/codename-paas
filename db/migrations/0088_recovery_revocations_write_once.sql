-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

ALTER POLICY recovery_user_disable ON users USING (disabled_at IS NULL);
ALTER POLICY recovery_membership_revoke ON memberships USING (revoked_at IS NULL);
ALTER POLICY recovery_grant_revoke ON project_grants USING (revoked_at IS NULL);
CREATE POLICY recovery_revoke_once ON api_tokens AS RESTRICTIVE FOR UPDATE TO codename_recovery
    USING (revoked_at IS NULL) WITH CHECK (revoked_at IS NOT NULL);
CREATE POLICY recovery_revoke_once ON agents AS RESTRICTIVE FOR UPDATE TO codename_recovery
    USING (revoked_at IS NULL) WITH CHECK (revoked_at IS NOT NULL);
CREATE POLICY recovery_revoke_once ON agent_certificates AS RESTRICTIVE FOR UPDATE TO codename_recovery
    USING (revoked_at IS NULL) WITH CHECK (revoked_at IS NOT NULL);
CREATE POLICY recovery_revoke_once ON confirmation_tokens AS RESTRICTIVE FOR UPDATE TO codename_recovery
    USING (revoked_at IS NULL) WITH CHECK (revoked_at IS NOT NULL);
CREATE POLICY recovery_revoke_once ON enrollments AS RESTRICTIVE FOR UPDATE TO codename_recovery
    USING (revoked_at IS NULL) WITH CHECK (revoked_at IS NOT NULL);
CREATE POLICY recovery_revoke_once ON human_sessions AS RESTRICTIVE FOR UPDATE TO codename_recovery
    USING (revoked_at IS NULL) WITH CHECK (revoked_at IS NOT NULL);
CREATE POLICY recovery_revoke_once ON agent_sealing_keys AS RESTRICTIVE FOR UPDATE TO codename_recovery
    USING (revoked_at IS NULL) WITH CHECK (revoked_at IS NOT NULL);

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;

DROP POLICY recovery_revoke_once ON agent_sealing_keys;
DROP POLICY recovery_revoke_once ON human_sessions;
DROP POLICY recovery_revoke_once ON enrollments;
DROP POLICY recovery_revoke_once ON confirmation_tokens;
DROP POLICY recovery_revoke_once ON agent_certificates;
DROP POLICY recovery_revoke_once ON agents;
DROP POLICY recovery_revoke_once ON api_tokens;
ALTER POLICY recovery_user_disable ON users USING (true);
ALTER POLICY recovery_membership_revoke ON memberships USING (true);
ALTER POLICY recovery_grant_revoke ON project_grants USING (true);

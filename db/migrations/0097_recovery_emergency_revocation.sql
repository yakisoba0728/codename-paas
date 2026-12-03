-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

GRANT SELECT (credential_version_id) ON provider_accounts TO codename_recovery;
GRANT SELECT (org_id, id, revoked_at), UPDATE (revoked_at) ON secret_versions TO codename_recovery;

CREATE POLICY recovery_emergency_material_read ON secret_versions AS RESTRICTIVE FOR SELECT TO codename_recovery
    USING (EXISTS (SELECT FROM recovery_states WHERE stage = 'checkpoint-unavailable')
        AND EXISTS (SELECT FROM provider_accounts a WHERE a.org_id = secret_versions.org_id
            AND a.credential_version_id = secret_versions.id));

CREATE POLICY recovery_emergency_material_revocation ON secret_versions AS RESTRICTIVE FOR UPDATE TO codename_recovery
    USING (EXISTS (SELECT FROM recovery_states WHERE stage = 'checkpoint-unavailable')
        AND EXISTS (SELECT FROM provider_accounts a WHERE a.org_id = secret_versions.org_id
            AND a.credential_version_id = secret_versions.id))
    WITH CHECK (revoked_at IS NOT NULL
        AND EXISTS (SELECT FROM recovery_states WHERE stage = 'checkpoint-unavailable')
        AND EXISTS (SELECT FROM provider_accounts a WHERE a.org_id = secret_versions.org_id
            AND a.credential_version_id = secret_versions.id));

CREATE POLICY recovery_revoke_once ON secret_versions AS RESTRICTIVE FOR UPDATE TO codename_recovery
    USING (revoked_at IS NULL) WITH CHECK (revoked_at IS NOT NULL);

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;

DROP POLICY recovery_revoke_once ON secret_versions;
DROP POLICY recovery_emergency_material_revocation ON secret_versions;
DROP POLICY recovery_emergency_material_read ON secret_versions;
REVOKE SELECT (org_id, id, revoked_at), UPDATE (revoked_at) ON secret_versions FROM codename_recovery;
REVOKE SELECT (credential_version_id) ON provider_accounts FROM codename_recovery;

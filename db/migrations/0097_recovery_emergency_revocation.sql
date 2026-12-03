-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

GRANT SELECT (credential_version_id) ON provider_accounts TO codename_recovery;
GRANT SELECT (revoked_at), UPDATE (revoked_at) ON secret_versions TO codename_recovery;

ALTER POLICY recovery_material_received ON secret_versions USING (
    EXISTS (SELECT FROM domain_events e WHERE e.org_id = secret_versions.org_id
        AND e.payload->>'secret' = secret_versions.secret_id::text AND e.payload->>'version' = secret_versions.id::text)
    OR (EXISTS (SELECT FROM recovery_states WHERE stage = 'checkpoint-unavailable')
        AND EXISTS (SELECT FROM provider_accounts a WHERE a.org_id = secret_versions.org_id
            AND a.credential_version_id = secret_versions.id)));

CREATE POLICY recovery_emergency_material_revocation ON secret_versions AS RESTRICTIVE FOR UPDATE TO codename_recovery
    USING (EXISTS (SELECT FROM recovery_states WHERE stage = 'checkpoint-unavailable')
        AND EXISTS (SELECT FROM provider_accounts a WHERE a.org_id = secret_versions.org_id
            AND a.credential_version_id = secret_versions.id))
    WITH CHECK (revoked_at IS NOT NULL
        AND EXISTS (SELECT FROM recovery_states WHERE stage = 'checkpoint-unavailable')
        AND EXISTS (SELECT FROM provider_accounts a WHERE a.org_id = secret_versions.org_id
            AND a.credential_version_id = secret_versions.id));

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;

DROP POLICY recovery_emergency_material_revocation ON secret_versions;
ALTER POLICY recovery_material_received ON secret_versions USING (
    EXISTS (SELECT FROM domain_events e WHERE e.org_id = secret_versions.org_id
        AND e.payload->>'secret' = secret_versions.secret_id::text AND e.payload->>'version' = secret_versions.id::text));
REVOKE SELECT (revoked_at), UPDATE (revoked_at) ON secret_versions FROM codename_recovery;
REVOKE SELECT (credential_version_id) ON provider_accounts FROM codename_recovery;

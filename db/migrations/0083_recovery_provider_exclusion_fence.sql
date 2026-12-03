-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

GRANT SELECT (org_id, event_type, source, payload) ON domain_events TO codename_recovery;
GRANT SELECT (org_id, id, secret_id) ON secret_versions TO codename_recovery;

CREATE POLICY recovery_material_attempt ON domain_events AS RESTRICTIVE FOR SELECT TO codename_recovery
    USING (source = 'worker' AND event_type = 'example.codename.provider-material.attempt-started'
        AND EXISTS (SELECT FROM recovery_targets t WHERE t.org_id = domain_events.org_id
            AND t.target_kind = 'provider' AND t.target_id::text = domain_events.payload->>'recoveryAccount')
        AND EXISTS (SELECT FROM recovery_states r WHERE r.stage = 'awaiting-providers'
            AND r.trust_generation::text = domain_events.payload->>'trustGeneration'));

CREATE POLICY recovery_material_received ON secret_versions AS RESTRICTIVE FOR SELECT TO codename_recovery
    USING (EXISTS (SELECT FROM domain_events e WHERE e.org_id = secret_versions.org_id
        AND e.payload->>'secret' = secret_versions.secret_id::text AND e.payload->>'version' = secret_versions.id::text));

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;

DROP POLICY recovery_material_received ON secret_versions;
DROP POLICY recovery_material_attempt ON domain_events;
REVOKE SELECT (org_id, id, secret_id) ON secret_versions FROM codename_recovery;
REVOKE SELECT (org_id, event_type, source, payload) ON domain_events FROM codename_recovery;

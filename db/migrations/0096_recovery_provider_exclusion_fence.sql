-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

GRANT SELECT (org_id, plan_id, plan_digest, action, trust_generation, phase) ON operations TO codename_recovery;
GRANT SELECT (org_id, id, plan_digest, action, trust_generation, typed_input) ON change_plans TO codename_recovery;

CREATE POLICY recovery_provider_operations ON operations AS RESTRICTIVE FOR SELECT TO codename_recovery
    USING (action = 'recovery-provider-reissue' AND EXISTS (SELECT FROM recovery_states r
        WHERE r.stage = 'awaiting-providers' AND r.trust_generation = operations.trust_generation));
CREATE POLICY recovery_provider_plans ON change_plans AS RESTRICTIVE FOR SELECT TO codename_recovery
    USING (action = 'recovery-provider-reissue' AND EXISTS (SELECT FROM recovery_states r
        WHERE r.stage = 'awaiting-providers' AND r.trust_generation = change_plans.trust_generation)
        AND EXISTS (SELECT FROM recovery_targets t WHERE t.org_id = change_plans.org_id AND t.target_kind = 'provider'
            AND t.target_id::text = change_plans.typed_input#>>'{providerMaterial,account}'));

CREATE POLICY recovery_deactivate_only ON provider_accounts AS RESTRICTIVE FOR UPDATE TO codename_recovery
    USING (true) WITH CHECK (NOT active);

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;

DROP POLICY recovery_deactivate_only ON provider_accounts;
DROP POLICY recovery_provider_plans ON change_plans;
DROP POLICY recovery_provider_operations ON operations;
REVOKE SELECT (org_id, id, plan_digest, action, trust_generation, typed_input) ON change_plans FROM codename_recovery;
REVOKE SELECT (org_id, plan_id, plan_digest, action, trust_generation, phase) ON operations FROM codename_recovery;

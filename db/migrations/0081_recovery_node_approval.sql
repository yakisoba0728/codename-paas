-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

CREATE POLICY recovery_node_mfa_evidence ON mfa_consumptions FOR SELECT TO codename_signer
    USING (EXISTS (
        SELECT FROM enrollment_decisions d
        JOIN enrollments e ON (e.org_id,e.id)=(d.org_id,d.enrollment_id)
        JOIN recovery_targets t ON (t.org_id,t.target_id)=(e.org_id,e.agent_id) AND t.target_kind='node'
        JOIN recovery_states r USING (installation_id)
        WHERE d.org_id=codename.tenant_org() AND d.mfa_challenge_id=mfa_consumptions.challenge_id
          AND d.enrollment_id::text=current_setting('app.recovery_enrollment_id',true)
          AND t.installation_id=codename.local_installation() AND t.excluded_at IS NULL
          AND r.stage='awaiting-nodes' AND r.trust_generation=e.trust_generation
    ));

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
DROP POLICY recovery_node_mfa_evidence ON mfa_consumptions;

-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

CREATE TABLE recovery_targets (
    installation_id uuid NOT NULL,
    target_kind text NOT NULL CHECK (target_kind IN ('node', 'provider')),
    org_id uuid NOT NULL,
    target_id uuid NOT NULL,
    marked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    excluded_at timestamptz,
    exclusion_reason text,
    PRIMARY KEY (installation_id, target_kind, org_id, target_id),
    FOREIGN KEY (installation_id, org_id) REFERENCES organizations (installation_id, id) ON DELETE CASCADE,
    CHECK ((excluded_at IS NULL) = (exclusion_reason IS NULL)),
    CHECK (exclusion_reason IS NULL OR length(btrim(exclusion_reason)) BETWEEN 1 AND 200),
    CHECK (excluded_at IS NULL OR excluded_at >= marked_at)
);
ALTER TABLE recovery_targets ENABLE ROW LEVEL SECURITY;
ALTER TABLE recovery_targets FORCE ROW LEVEL SECURITY;
CREATE POLICY installation_scope ON recovery_targets TO codename_api, codename_worker, codename_signer, codename_recovery
    USING (installation_id = codename.local_installation())
    WITH CHECK (installation_id = codename.local_installation());
CREATE POLICY recovery_mark_during_replay ON recovery_targets AS RESTRICTIVE FOR INSERT TO codename_recovery
    WITH CHECK (excluded_at IS NULL AND EXISTS (
        SELECT FROM recovery_states s WHERE s.installation_id=recovery_targets.installation_id
          AND s.stage IN ('awaiting-checkpoint','checkpoint-unavailable')));
CREATE POLICY recovery_exclusion_once ON recovery_targets AS RESTRICTIVE FOR UPDATE TO codename_recovery
    USING (excluded_at IS NULL AND EXISTS (
        SELECT FROM recovery_states s WHERE s.installation_id=recovery_targets.installation_id
          AND ((target_kind='node' AND s.stage='awaiting-nodes') OR (target_kind='provider' AND s.stage='awaiting-providers'))))
    WITH CHECK (excluded_at IS NOT NULL);
CREATE POLICY recovery_reset_before_replay ON recovery_targets AS RESTRICTIVE FOR DELETE TO codename_recovery
    USING (EXISTS (SELECT FROM recovery_states s WHERE s.installation_id = recovery_targets.installation_id AND s.stage = 'awaiting-checkpoint'));

GRANT SELECT ON recovery_targets TO codename_api, codename_worker, codename_signer, codename_recovery;
GRANT INSERT, DELETE, UPDATE (excluded_at, exclusion_reason) ON recovery_targets TO codename_recovery;
GRANT SELECT (trust_generation) ON agents TO codename_recovery;

-- Recovery must enumerate every organization's keys before binding ordinary tenant RLS.
GRANT SELECT (id, installation_id) ON organizations TO codename_recovery;
CREATE POLICY recovery_organizations ON organizations FOR SELECT TO codename_recovery
    USING (installation_id = codename.local_installation());
CREATE POLICY recovery_organizations_scope ON organizations AS RESTRICTIVE FOR SELECT TO codename_recovery
    USING (installation_id = codename.local_installation());
GRANT SELECT (trust_generation, expires_at, recent_mfa_at) ON human_sessions TO codename_recovery;

CREATE POLICY recovery_excluded_agent ON agents AS RESTRICTIVE TO codename_signer
    USING (NOT EXISTS (SELECT FROM recovery_targets t JOIN recovery_states r USING (installation_id)
        WHERE t.target_kind='node' AND t.org_id=agents.org_id AND t.target_id=agents.id
          AND t.excluded_at IS NOT NULL AND r.stage<>'unlocked'))
    WITH CHECK (NOT EXISTS (SELECT FROM recovery_targets t JOIN recovery_states r USING (installation_id)
        WHERE t.target_kind='node' AND t.org_id=agents.org_id AND t.target_id=agents.id
          AND t.excluded_at IS NOT NULL AND r.stage<>'unlocked'));
CREATE POLICY recovery_excluded_certificate ON agent_certificates AS RESTRICTIVE FOR INSERT TO codename_signer
    WITH CHECK (NOT EXISTS (SELECT FROM recovery_targets t JOIN recovery_states r USING (installation_id)
        WHERE t.target_kind='node' AND t.org_id=agent_certificates.org_id AND t.target_id=agent_certificates.agent_id
          AND t.excluded_at IS NOT NULL AND r.stage<>'unlocked'));
CREATE POLICY recovery_excluded_provider ON provider_accounts AS RESTRICTIVE FOR UPDATE TO codename_api
    WITH CHECK (NOT active OR NOT EXISTS (SELECT FROM recovery_targets t
        WHERE t.target_kind='provider' AND t.org_id=provider_accounts.org_id AND t.target_id=provider_accounts.id
          AND t.excluded_at IS NOT NULL AND EXISTS (SELECT FROM recovery_states r WHERE r.stage<>'unlocked')));

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
DROP POLICY recovery_excluded_provider ON provider_accounts;
DROP POLICY recovery_excluded_certificate ON agent_certificates;
DROP POLICY recovery_excluded_agent ON agents;
REVOKE SELECT (trust_generation, expires_at, recent_mfa_at) ON human_sessions FROM codename_recovery;
DROP POLICY recovery_organizations_scope ON organizations;
DROP POLICY recovery_organizations ON organizations;
REVOKE SELECT (id, installation_id) ON organizations FROM codename_recovery;
REVOKE SELECT (trust_generation) ON agents FROM codename_recovery;
DROP TABLE recovery_targets;

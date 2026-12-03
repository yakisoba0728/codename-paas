-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

CREATE TABLE agent_identity_quarantines (
    installation_id uuid NOT NULL,
    org_id uuid NOT NULL,
    agent_id uuid NOT NULL,
    enrollment_generation generation_no NOT NULL,
    trust_generation generation_no NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    detected_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    previous_fingerprint sha256_digest NOT NULL,
    previous_address inet NOT NULL,
    new_fingerprint sha256_digest NOT NULL,
    new_address inet NOT NULL,
    released_at timestamptz,
    released_by uuid,
    release_approval_id uuid,
    release_mfa_challenge_id uuid UNIQUE REFERENCES mfa_consumptions (challenge_id),
    PRIMARY KEY (org_id, id),
    FOREIGN KEY (installation_id, org_id) REFERENCES organizations (installation_id, id),
    FOREIGN KEY (org_id, agent_id) REFERENCES agents (org_id, id),
    FOREIGN KEY (org_id, released_by) REFERENCES memberships (org_id, user_id),
    CHECK (num_nonnulls(released_at, released_by, release_approval_id, release_mfa_challenge_id) IN (0, 4))
);
CREATE UNIQUE INDEX agent_identity_quarantine_active
    ON agent_identity_quarantines (org_id, agent_id, enrollment_generation, trust_generation)
    WHERE released_at IS NULL;
ALTER TABLE agent_identity_quarantines ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_identity_quarantines FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_identity_quarantine_scope ON agent_identity_quarantines TO codename_api, codename_signer
    USING (org_id = codename.tenant_org() AND installation_id = codename.local_installation())
    WITH CHECK (org_id = codename.tenant_org() AND installation_id = codename.local_installation());
CREATE POLICY agent_identity_quarantine_release_once ON agent_identity_quarantines
    AS RESTRICTIVE FOR UPDATE TO codename_api
    USING (released_at IS NULL) WITH CHECK (released_at IS NOT NULL);
GRANT SELECT ON agent_identity_quarantines TO codename_api, codename_signer;
GRANT UPDATE (released_at, released_by, release_approval_id, release_mfa_challenge_id)
    ON agent_identity_quarantines TO codename_api;
GRANT INSERT (installation_id, org_id, agent_id, enrollment_generation, trust_generation, previous_fingerprint,
    previous_address, new_fingerprint, new_address) ON agent_identity_quarantines TO codename_signer;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;

DROP TABLE agent_identity_quarantines;

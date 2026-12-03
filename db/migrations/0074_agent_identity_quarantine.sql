-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

ALTER POLICY scoped_lookup ON enrollment_token_index TO codename_api, codename_worker, codename_recovery;

CREATE TABLE agent_identity_quarantines (
    installation_id uuid NOT NULL,
    org_id uuid NOT NULL,
    agent_id uuid NOT NULL,
    trust_generation generation_no NOT NULL,
    enrollment_generation generation_no NOT NULL,
    incident_id uuid NOT NULL DEFAULT gen_random_uuid(),
    detected_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    previous_certificate_fingerprint sha256_digest NOT NULL,
    previous_remote_address inet NOT NULL,
    incoming_certificate_fingerprint sha256_digest NOT NULL,
    incoming_remote_address inet NOT NULL,
    released_at timestamptz,
    released_by uuid,
    release_operation_id uuid,
    release_mfa_challenge_id uuid UNIQUE,
    PRIMARY KEY (org_id, incident_id),
    FOREIGN KEY (installation_id, org_id) REFERENCES organizations (installation_id, id),
    FOREIGN KEY (org_id, agent_id) REFERENCES agents (org_id, id),
    FOREIGN KEY (org_id, released_by) REFERENCES memberships (org_id, user_id),
    FOREIGN KEY (org_id, release_operation_id) REFERENCES operations (org_id, id),
    FOREIGN KEY (release_mfa_challenge_id) REFERENCES mfa_consumptions (challenge_id),
    CHECK (num_nonnulls(released_at, released_by, release_operation_id, release_mfa_challenge_id) IN (0, 4)),
    CHECK (released_at IS NULL OR released_at >= detected_at)
);
CREATE UNIQUE INDEX agent_identity_quarantines_current
    ON agent_identity_quarantines (org_id, agent_id, trust_generation, enrollment_generation) WHERE released_at IS NULL;

ALTER TABLE agent_identity_quarantines ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_identity_quarantines FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON agent_identity_quarantines TO codename_api, codename_signer
    USING (org_id = codename.tenant_org() AND installation_id = codename.local_installation())
    WITH CHECK (org_id = codename.tenant_org() AND installation_id = codename.local_installation());
CREATE POLICY quarantine_record ON agent_identity_quarantines AS RESTRICTIVE FOR INSERT TO codename_signer
    WITH CHECK (released_at IS NULL);
CREATE POLICY quarantine_release_once ON agent_identity_quarantines AS RESTRICTIVE FOR UPDATE TO codename_api
    USING (released_at IS NULL) WITH CHECK (released_at IS NOT NULL);

GRANT SELECT, INSERT ON agent_identity_quarantines TO codename_signer;
GRANT SELECT ON agent_identity_quarantines TO codename_api;
GRANT UPDATE (released_at, released_by, release_operation_id, release_mfa_challenge_id)
    ON agent_identity_quarantines TO codename_api;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;

DROP TABLE agent_identity_quarantines;
ALTER POLICY scoped_lookup ON enrollment_token_index TO codename_api, codename_worker, codename_signer, codename_recovery;

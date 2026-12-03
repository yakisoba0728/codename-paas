-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

CREATE TABLE agent_identity_quarantines (
    installation_id uuid NOT NULL,
    org_id uuid NOT NULL,
    agent_id uuid NOT NULL,
    enrollment_generation generation_no NOT NULL,
    trust_generation generation_no NOT NULL,
    detected_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    previous_fingerprint sha256_digest NOT NULL,
    previous_address inet NOT NULL,
    new_fingerprint sha256_digest NOT NULL,
    new_address inet NOT NULL,
    released_at timestamptz,
    released_by name,
    release_reason text CHECK (length(btrim(release_reason)) BETWEEN 1 AND 512),
    PRIMARY KEY (org_id, agent_id, enrollment_generation, trust_generation, detected_at),
    FOREIGN KEY (installation_id, org_id) REFERENCES organizations (installation_id, id),
    FOREIGN KEY (org_id, agent_id) REFERENCES agents (org_id, id),
    CHECK (num_nonnulls(released_at, released_by, release_reason) IN (0, 3))
);
CREATE UNIQUE INDEX agent_identity_quarantine_active
    ON agent_identity_quarantines (org_id, agent_id, enrollment_generation, trust_generation)
    WHERE released_at IS NULL;
ALTER TABLE agent_identity_quarantines ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_identity_quarantines FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_identity_quarantine_scope ON agent_identity_quarantines TO codename_migrator, codename_signer
    USING (org_id = codename.tenant_org() AND installation_id = codename.local_installation())
    WITH CHECK (org_id = codename.tenant_org() AND installation_id = codename.local_installation());
GRANT SELECT ON agent_identity_quarantines TO codename_signer;
GRANT INSERT (installation_id, org_id, agent_id, enrollment_generation, trust_generation, previous_fingerprint,
    previous_address, new_fingerprint, new_address) ON agent_identity_quarantines TO codename_signer;

-- +goose StatementBegin
CREATE FUNCTION release_agent_identity_quarantine(p_installation uuid, p_org uuid, p_agent uuid,
    p_enrollment bigint, p_trust bigint, p_detected_at timestamptz, p_reason text)
RETURNS boolean LANGUAGE plpgsql
SET search_path = pg_catalog, codename, pg_temp
AS $release$
BEGIN
    PERFORM set_config('app.installation_id', p_installation::text, true),
            set_config('app.org_id', p_org::text, true);
    UPDATE agent_identity_quarantines
    SET released_at = clock_timestamp(), released_by = session_user, release_reason = p_reason
    WHERE installation_id = p_installation AND org_id = p_org AND agent_id = p_agent
      AND enrollment_generation = p_enrollment AND trust_generation = p_trust
      AND detected_at = p_detected_at AND released_at IS NULL;
    RETURN FOUND;
END
$release$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION release_agent_identity_quarantine(uuid, uuid, uuid, bigint, bigint, timestamptz, text) FROM PUBLIC;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;

DROP FUNCTION release_agent_identity_quarantine(uuid, uuid, uuid, bigint, bigint, timestamptz, text);
DROP TABLE agent_identity_quarantines;

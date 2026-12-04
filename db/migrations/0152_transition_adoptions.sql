-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

ALTER TABLE agent_progress_checkpoints
    ADD COLUMN observation_lease_until timestamptz,
    ADD COLUMN edge_route_binding_capable boolean NOT NULL DEFAULT false,
    ADD COLUMN docker_serving_capable boolean NOT NULL DEFAULT false;
ALTER TABLE resource_observations
    ALTER COLUMN report_counter TYPE seq_no,
    ADD COLUMN report_session_id uuid;

GRANT SELECT (reason) ON operations TO codename_signer;
GRANT SELECT (diff_digest) ON change_plans TO codename_signer;
GRANT SELECT ON plan_index TO codename_signer;
GRANT SELECT (active_group_id) ON assignments TO codename_signer;

CREATE TABLE transition_adoption_verifications (
    org_id uuid NOT NULL,
    plan_id uuid NOT NULL,
    plan_digest sha256_digest NOT NULL,
    evidence_digest sha256_digest NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, plan_id),
    UNIQUE (org_id, plan_id, plan_digest, evidence_digest),
    FOREIGN KEY (org_id, plan_id, plan_digest) REFERENCES change_plans (org_id, id, plan_digest) ON DELETE CASCADE
);

ALTER TABLE transition_adoption_verifications ENABLE ROW LEVEL SECURITY;
ALTER TABLE transition_adoption_verifications FORCE ROW LEVEL SECURITY;
CREATE POLICY transition_verifications_org ON transition_adoption_verifications TO codename_api, codename_signer
    USING (org_id = tenant_org()) WITH CHECK (org_id = tenant_org());
GRANT SELECT ON transition_adoption_verifications TO codename_api;
GRANT SELECT, INSERT, UPDATE (expires_at) ON transition_adoption_verifications TO codename_signer;

CREATE TABLE transition_adoptions (
    org_id uuid NOT NULL,
    previous_operation_id uuid NOT NULL,
    target_id uuid NOT NULL,
    resource_id uuid NOT NULL,
    adoption_operation_id uuid NOT NULL,
    plan_id uuid NOT NULL,
    plan_digest sha256_digest NOT NULL,
    previous_fence generation_no NOT NULL,
    evidence jsonb NOT NULL CHECK (jsonb_typeof(evidence) = 'object'),
    evidence_digest sha256_digest NOT NULL,
    reason text NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 512),
    mfa_challenge_id uuid NOT NULL,
    approver_session_id uuid NOT NULL,
    adopted_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (org_id, previous_operation_id, target_id, resource_id),
    UNIQUE (org_id, adoption_operation_id),
    UNIQUE (org_id, target_id, resource_id, previous_fence),
    FOREIGN KEY (org_id, previous_operation_id) REFERENCES operations (org_id, id),
    FOREIGN KEY (org_id, adoption_operation_id) REFERENCES operations (org_id, id),
    FOREIGN KEY (org_id, target_id) REFERENCES targets (org_id, id),
    FOREIGN KEY (org_id, plan_id, plan_digest, evidence_digest)
        REFERENCES transition_adoption_verifications (org_id, plan_id, plan_digest, evidence_digest),
    FOREIGN KEY (mfa_challenge_id) REFERENCES mfa_consumptions (challenge_id),
    FOREIGN KEY (mfa_challenge_id, approver_session_id) REFERENCES step_up_challenges (id, session_id),
    CHECK (adoption_operation_id <> previous_operation_id)
);

ALTER TABLE transition_adoptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE transition_adoptions FORCE ROW LEVEL SECURITY;
CREATE POLICY transition_adoptions_org ON transition_adoptions TO codename_api, codename_signer, codename_worker
    USING (org_id = tenant_org()) WITH CHECK (org_id = tenant_org());
GRANT SELECT, INSERT ON transition_adoptions TO codename_api;
GRANT SELECT ON transition_adoptions TO codename_worker, codename_signer;

CREATE TABLE transition_adoption_uses (
    org_id uuid NOT NULL,
    adoption_operation_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    step_no integer NOT NULL,
    sequence_no generation_no NOT NULL,
    signed_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, adoption_operation_id),
    UNIQUE (org_id, operation_id, step_no, sequence_no),
    FOREIGN KEY (org_id, adoption_operation_id)
        REFERENCES transition_adoptions (org_id, adoption_operation_id),
    FOREIGN KEY (org_id, operation_id, step_no, sequence_no)
        REFERENCES signed_envelopes (org_id, operation_id, step_no, sequence_no),
    CHECK (adoption_operation_id <> operation_id)
);

ALTER TABLE transition_adoption_uses ENABLE ROW LEVEL SECURITY;
ALTER TABLE transition_adoption_uses FORCE ROW LEVEL SECURITY;
CREATE POLICY transition_adoption_uses_org ON transition_adoption_uses TO codename_signer
    USING (org_id = tenant_org()) WITH CHECK (org_id = tenant_org());
GRANT SELECT, INSERT ON transition_adoption_uses TO codename_signer;

CREATE POLICY transition_adoption_mfa_evidence ON mfa_consumptions FOR SELECT TO codename_signer
    USING (EXISTS (
        SELECT FROM transition_adoptions adopted
        WHERE (adopted.mfa_challenge_id,adopted.approver_session_id)=(mfa_consumptions.challenge_id,mfa_consumptions.session_id)
          AND adopted.org_id=codename.tenant_org()
    ));

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;

DROP POLICY transition_adoption_mfa_evidence ON mfa_consumptions;
DROP TABLE transition_adoption_uses;
DROP TABLE transition_adoptions;
DROP TABLE transition_adoption_verifications;
REVOKE SELECT ON plan_index FROM codename_signer;
REVOKE SELECT (diff_digest) ON change_plans FROM codename_signer;
REVOKE SELECT (reason) ON operations FROM codename_signer;
REVOKE SELECT (active_group_id) ON assignments FROM codename_signer;
DELETE FROM resource_observations WHERE report_counter=0;
ALTER TABLE resource_observations
    DROP COLUMN report_session_id,
    ALTER COLUMN report_counter TYPE generation_no;
ALTER TABLE agent_progress_checkpoints
    DROP COLUMN edge_route_binding_capable,
    DROP COLUMN docker_serving_capable,
    DROP COLUMN observation_lease_until;

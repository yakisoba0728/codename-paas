-- +goose Up
CREATE TABLE codename.agent_replacement_approvals (
    org_id uuid NOT NULL,
    id uuid NOT NULL,
    agent_id uuid NOT NULL,
    purpose text NOT NULL CHECK (purpose IN ('rotate', 'return')),
    enrollment_generation codename.generation_no NOT NULL,
    trust_generation codename.generation_no NOT NULL,
    previous_certificate codename.sha256_digest NOT NULL,
    previous_key_id codename.sha256_digest NOT NULL,
    new_key_id codename.sha256_digest NOT NULL CHECK (new_key_id <> previous_key_id),
    csr_digest codename.sha256_digest,
    intent_digest codename.sha256_digest NOT NULL,
    approver_id uuid NOT NULL,
    approver_session_id uuid NOT NULL,
    mfa_challenge_id uuid NOT NULL UNIQUE REFERENCES codename.mfa_consumptions (challenge_id),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    revoked_at timestamptz,
    PRIMARY KEY (org_id, id),
    FOREIGN KEY (org_id, agent_id) REFERENCES codename.agents (org_id, id),
    FOREIGN KEY (org_id, approver_id) REFERENCES codename.memberships (org_id, user_id),
    FOREIGN KEY (approver_session_id, approver_id) REFERENCES codename.human_sessions (id, user_id),
    FOREIGN KEY (mfa_challenge_id, approver_session_id) REFERENCES codename.step_up_challenges (id, session_id),
    CHECK ((purpose = 'return') = (csr_digest IS NOT NULL))
);
CREATE INDEX agent_replacement_live ON codename.agent_replacement_approvals
    (org_id, agent_id, purpose, expires_at) WHERE consumed_at IS NULL AND revoked_at IS NULL;

ALTER TABLE codename.agent_replacement_approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE codename.agent_replacement_approvals FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_replacement_scope ON codename.agent_replacement_approvals TO codename_api, codename_signer
    USING (org_id = codename.tenant_org()) WITH CHECK (org_id = codename.tenant_org());
GRANT SELECT ON codename.agent_replacement_approvals TO codename_api, codename_signer;
GRANT INSERT (org_id, id, agent_id, purpose, enrollment_generation, trust_generation, previous_certificate,
    previous_key_id, new_key_id, csr_digest, intent_digest, approver_id, approver_session_id, mfa_challenge_id, expires_at),
    UPDATE (revoked_at) ON codename.agent_replacement_approvals TO codename_api;
GRANT UPDATE (consumed_at) ON codename.agent_replacement_approvals TO codename_signer;

ALTER TABLE codename.agent_return_challenges
    ADD COLUMN purpose text CHECK (purpose IN ('rotate', 'return')),
    ADD COLUMN challenge_nonce bytea CHECK (octet_length(challenge_nonce) = 32),
    ADD COLUMN bound_identity_key bytea CHECK (octet_length(bound_identity_key) = 32),
    ADD COLUMN bound_certificate codename.sha256_digest,
    ADD COLUMN bound_key_id codename.sha256_digest,
    ADD COLUMN bound_enrollment_generation codename.generation_no,
    ADD COLUMN bound_trust_generation codename.generation_no,
    ADD COLUMN approval_id uuid,
    ADD COLUMN approval_mfa uuid,
    ADD COLUMN result_csr_digest codename.sha256_digest,
    ADD FOREIGN KEY (org_id, approval_id) REFERENCES codename.agent_replacement_approvals (org_id, id),
    ADD CHECK (purpose IS NULL OR (challenge_nonce IS NOT NULL AND bound_identity_key IS NOT NULL
        AND bound_certificate IS NOT NULL AND bound_key_id IS NOT NULL
        AND bound_enrollment_generation IS NOT NULL AND bound_trust_generation IS NOT NULL));
GRANT UPDATE (delivery_public_key) ON codename.agents TO codename_signer;

-- +goose Down
REVOKE UPDATE (delivery_public_key) ON codename.agents FROM codename_signer;
ALTER TABLE codename.agent_return_challenges DROP COLUMN result_csr_digest, DROP COLUMN approval_mfa,
    DROP COLUMN approval_id, DROP COLUMN bound_trust_generation, DROP COLUMN bound_enrollment_generation,
    DROP COLUMN bound_key_id, DROP COLUMN bound_certificate, DROP COLUMN bound_identity_key, DROP COLUMN challenge_nonce, DROP COLUMN purpose;
DROP TABLE codename.agent_replacement_approvals;

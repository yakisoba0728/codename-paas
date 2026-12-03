-- +goose Up
ALTER TABLE codename.enrollments ADD COLUMN issued_at timestamptz;
ALTER TABLE codename.enrollments NO FORCE ROW LEVEL SECURITY;
UPDATE codename.enrollments SET issued_at=expires_at-interval '10 minutes';
ALTER TABLE codename.enrollments FORCE ROW LEVEL SECURITY;
ALTER TABLE codename.enrollments ALTER COLUMN issued_at SET DEFAULT now();
GRANT SELECT (issued_at) ON codename.enrollments TO codename_signer;
GRANT SELECT (installation_id) ON codename.organizations TO codename_signer;
GRANT SELECT ON codename.enrollment_token_index TO codename_signer;
CREATE POLICY enrollment_id_lookup ON codename.enrollment_token_index FOR SELECT TO codename_signer
    USING (enrollment_id::text = current_setting('app.lookup_enrollment',true));

ALTER TABLE codename.enrollment_decisions ADD COLUMN approver_session_id uuid
    DEFAULT NULLIF(current_setting('app.session_id',true),'')::uuid;
ALTER TABLE codename.enrollment_decisions ADD FOREIGN KEY (mfa_challenge_id,approver_session_id)
    REFERENCES codename.step_up_challenges (id,session_id);

CREATE TABLE codename.agent_enrollment_challenges (
    org_id uuid NOT NULL,
    enrollment_id uuid NOT NULL,
    id uuid NOT NULL,
    nonce bytea NOT NULL CHECK (octet_length(nonce)=32),
    nonce_mac codename.sha256_digest NOT NULL,
    csr_digest codename.sha256_digest NOT NULL,
    identity_key bytea NOT NULL CHECK (octet_length(identity_key)=32),
    token_digest codename.sha256_digest NOT NULL,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    PRIMARY KEY (org_id,enrollment_id,id),
    FOREIGN KEY (org_id,enrollment_id) REFERENCES codename.enrollments (org_id,id) ON DELETE CASCADE
);
ALTER TABLE codename.agent_enrollment_challenges ENABLE ROW LEVEL SECURITY;
ALTER TABLE codename.agent_enrollment_challenges FORCE ROW LEVEL SECURITY;
CREATE POLICY enrollment_challenge_scope ON codename.agent_enrollment_challenges TO codename_signer
    USING (org_id=codename.tenant_org()) WITH CHECK (org_id=codename.tenant_org());
GRANT SELECT, INSERT, UPDATE (consumed_at) ON codename.agent_enrollment_challenges TO codename_signer;

-- +goose Down
DROP TABLE codename.agent_enrollment_challenges;
ALTER TABLE codename.enrollment_decisions DROP COLUMN approver_session_id;
DROP POLICY enrollment_id_lookup ON codename.enrollment_token_index;
REVOKE SELECT ON codename.enrollment_token_index FROM codename_signer;
REVOKE SELECT (installation_id) ON codename.organizations FROM codename_signer;
REVOKE SELECT (issued_at) ON codename.enrollments FROM codename_signer;
ALTER TABLE codename.enrollments DROP COLUMN issued_at;

-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

ALTER TABLE enrollments ADD COLUMN issued_at timestamptz;
ALTER TABLE enrollments NO FORCE ROW LEVEL SECURITY;
UPDATE enrollments SET issued_at=expires_at-interval '10 minutes';
ALTER TABLE enrollments FORCE ROW LEVEL SECURITY;
ALTER TABLE enrollments ALTER COLUMN issued_at SET DEFAULT now();
GRANT SELECT (issued_at) ON enrollments TO codename_signer;
GRANT SELECT (installation_id) ON organizations TO codename_signer;
GRANT SELECT ON enrollment_token_index TO codename_signer;
ALTER POLICY scoped_lookup ON enrollment_token_index TO codename_api, codename_worker, codename_recovery;
CREATE POLICY enrollment_id_lookup ON enrollment_token_index FOR SELECT TO codename_signer
    USING (enrollment_id::text = current_setting('app.lookup_enrollment',true));

ALTER TABLE enrollment_decisions ADD COLUMN approver_session_id uuid
    DEFAULT NULLIF(current_setting('app.session_id',true),'')::uuid;
ALTER TABLE enrollment_decisions ADD FOREIGN KEY (mfa_challenge_id,approver_session_id)
    REFERENCES step_up_challenges (id,session_id);

CREATE TABLE agent_enrollment_challenges (
    org_id uuid NOT NULL,
    enrollment_id uuid NOT NULL,
    id uuid NOT NULL,
    nonce bytea NOT NULL CHECK (octet_length(nonce)=32),
    nonce_mac sha256_digest NOT NULL,
    csr_digest sha256_digest NOT NULL,
    identity_key bytea NOT NULL CHECK (octet_length(identity_key)=32),
    token_digest sha256_digest NOT NULL,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    PRIMARY KEY (org_id,enrollment_id,id),
    FOREIGN KEY (org_id,enrollment_id) REFERENCES enrollments (org_id,id) ON DELETE CASCADE
);
ALTER TABLE agent_enrollment_challenges ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_enrollment_challenges FORCE ROW LEVEL SECURITY;
CREATE POLICY enrollment_challenge_scope ON agent_enrollment_challenges TO codename_signer
    USING (org_id=codename.tenant_org()) WITH CHECK (org_id=codename.tenant_org());
GRANT SELECT, INSERT, UPDATE (consumed_at) ON agent_enrollment_challenges TO codename_signer;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;

DROP TABLE agent_enrollment_challenges;
ALTER TABLE enrollment_decisions DROP COLUMN approver_session_id;
DROP POLICY enrollment_id_lookup ON enrollment_token_index;
ALTER POLICY scoped_lookup ON enrollment_token_index TO codename_api, codename_worker, codename_signer, codename_recovery;
REVOKE SELECT ON enrollment_token_index FROM codename_signer;
REVOKE SELECT (installation_id) ON organizations FROM codename_signer;
REVOKE SELECT (issued_at) ON enrollments FROM codename_signer;
ALTER TABLE enrollments DROP COLUMN issued_at;

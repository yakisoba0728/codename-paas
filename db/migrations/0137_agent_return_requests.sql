-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

-- The signer records a proven expired-certificate return as one Pending enrollment of the
-- existing agent. A person approves it with approveEnrollment; the column grant leaves the
-- approval, poll, generation and revocation columns to their defaults.
GRANT INSERT (org_id, id, target_id, agent_id, requested_roles, token_mac, consumed_at, csr_fingerprint,
    csr_der, delivery_public_key, trust_generation, expires_at, phase) ON enrollments TO codename_signer;
CREATE POLICY signer_return_request ON enrollments AS RESTRICTIVE FOR INSERT TO codename_signer
    WITH CHECK (enrollments.agent_id IS NOT NULL AND enrollments.phase = 'Pending'
        AND enrollments.consumed_at IS NOT NULL AND enrollments.delivery_public_key IS NOT NULL
        AND enrollments.csr_fingerprint = sha256(enrollments.csr_der)
        AND enrollments.token_mac = sha256(convert_to('codename/return-request/v1:' || enrollments.id::text, 'UTF8'))
        AND enrollments.expires_at > statement_timestamp()
        AND enrollments.expires_at <= statement_timestamp() + interval '24 hours'
        AND EXISTS (
            SELECT FROM agents AS a
            WHERE (a.org_id, a.id, a.target_id, a.trust_generation)
                    = (enrollments.org_id, enrollments.agent_id, enrollments.target_id, enrollments.trust_generation)
                AND a.approved_roles = enrollments.requested_roles
                AND a.approved_at IS NOT NULL AND a.revoked_at IS NULL));
CREATE UNIQUE INDEX enrollments_open_return ON enrollments (org_id, agent_id)
    WHERE agent_id IS NOT NULL AND phase = 'Pending' AND revoked_at IS NULL;

-- The signer closes only an expired open request before recording the next one. The policy
-- leaves its locked reads of revoked enrollments visible; the trigger keeps revocation final.
GRANT UPDATE (revoked_at) ON enrollments TO codename_signer;
CREATE POLICY signer_return_request_close ON enrollments AS RESTRICTIVE FOR UPDATE TO codename_signer
    USING (true)
    WITH CHECK (revoked_at IS NULL OR (agent_id IS NOT NULL AND phase = 'Pending' AND expires_at <= statement_timestamp()));
-- +goose StatementBegin
CREATE FUNCTION enforce_enrollment_revocation() RETURNS trigger LANGUAGE plpgsql
SET search_path = codename, pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'enrollment revocation is final' USING ERRCODE = '23514';
END;
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION enforce_enrollment_revocation() FROM PUBLIC;
CREATE TRIGGER enforce_enrollment_revocation
    BEFORE UPDATE OF revoked_at ON enrollments
    FOR EACH ROW WHEN (OLD.revoked_at IS NOT NULL) EXECUTE FUNCTION enforce_enrollment_revocation();

-- A return approval names the request it approves and the quarantine incident it released.
ALTER TABLE agent_replacement_approvals
    ADD COLUMN enrollment_id uuid,
    ADD COLUMN quarantine_incident_id uuid,
    ADD FOREIGN KEY (org_id, enrollment_id) REFERENCES enrollments (org_id, id),
    ADD FOREIGN KEY (org_id, quarantine_incident_id) REFERENCES agent_identity_quarantines (org_id, incident_id),
    ADD UNIQUE (org_id, enrollment_id),
    ADD CHECK ((purpose = 'return') = (enrollment_id IS NOT NULL)),
    ADD CHECK (quarantine_incident_id IS NULL OR purpose = 'return');
GRANT INSERT (enrollment_id, quarantine_incident_id) ON agent_replacement_approvals TO codename_api;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;

REVOKE INSERT (enrollment_id, quarantine_incident_id) ON agent_replacement_approvals FROM codename_api;
ALTER TABLE agent_replacement_approvals DROP COLUMN quarantine_incident_id, DROP COLUMN enrollment_id;
DROP TRIGGER enforce_enrollment_revocation ON enrollments;
DROP FUNCTION enforce_enrollment_revocation();
DROP POLICY signer_return_request_close ON enrollments;
REVOKE UPDATE (revoked_at) ON enrollments FROM codename_signer;
DROP INDEX enrollments_open_return;
DROP POLICY signer_return_request ON enrollments;
REVOKE INSERT (org_id, id, target_id, agent_id, requested_roles, token_mac, consumed_at, csr_fingerprint,
    csr_der, delivery_public_key, trust_generation, expires_at, phase) ON enrollments FROM codename_signer;

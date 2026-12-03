package postgres

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// readReturnedCertificate reads the current certificate that an agent's return request replaces.
// The request is approvable only after that certificate expired and when it brings a new sealing
// key. It returns the certificate fingerprint that the signer compares with the returning peer.
func readReturnedCertificate(ctx context.Context, rows *planRows, agent, enrollment pgtype.UUID, trust work.Generation) (work.Digest, error) {
	var chain []byte
	var expired, fresh bool
	err := rows.raw.QueryRow(ctx, `
SELECT c.certificate_chain_der, c.expires_at<=statement_timestamp(),
       a.delivery_public_key IS NOT NULL AND e.delivery_public_key IS NOT NULL AND a.delivery_public_key<>e.delivery_public_key
FROM enrollments e
JOIN agents a ON (a.org_id,a.id,a.trust_generation)=(e.org_id,e.agent_id,e.trust_generation)
JOIN LATERAL (
    SELECT cert.certificate_chain_der, cert.issued_at, cert.expires_at, cert.revoked_at
    FROM agent_certificates AS cert
    WHERE (cert.org_id,cert.agent_id,cert.trust_generation,cert.enrollment_generation)
        =(a.org_id,a.id,a.trust_generation,a.enrollment_generation)
      AND cert.activated_at IS NOT NULL
    ORDER BY cert.activated_at DESC,cert.issued_at DESC,cert.serial DESC LIMIT 1
) AS c ON c.revoked_at IS NULL AND c.issued_at<=statement_timestamp()
WHERE e.org_id=$1 AND e.id=$2 AND e.agent_id=$3 AND e.trust_generation=$4
  AND a.approved_at IS NOT NULL AND a.revoked_at IS NULL`,
		rows.org(), enrollment, agent, signedStepGeneration(uint64(trust))).Scan(&chain, &expired, &fresh)
	if errors.Is(err, pgx.ErrNoRows) {
		return work.Digest{}, errcode.PLAN003
	}
	if err != nil {
		return work.Digest{}, databaseError("could not read the returning agent certificate", err)
	}
	certs, err := x509.ParseCertificates(chain)
	if err != nil || len(certs) == 0 || !fresh {
		return work.Digest{}, errcode.AGENT001
	}
	if !expired {
		return work.Digest{}, errcode.PLAN003
	}
	return sha256.Sum256(certs[0].Raw), nil
}

// recordReturnApproval records the approval that the signer consumes when it issues the return. It
// names the request, the expired certificate and sealing key it replaces, the request's new key and
// CSR, the consumed proof and its session, and the incident that proof released, so the signer can
// recompute the approveEnrollment intent from the row (trust.EnrollmentApprovalDigest).
func recordReturnApproval(ctx context.Context, rows *planRows, enrollment pgtype.UUID, input ports.EnrollmentDecision,
	certificate work.Digest, receipt ports.StepUpReceipt) error {
	var incident pgtype.UUID
	if input.Incident != (work.ID{}) {
		incident = postgresID(input.Incident)
	}
	tag, err := rows.raw.Exec(ctx, `
INSERT INTO agent_replacement_approvals (org_id,id,agent_id,purpose,enrollment_generation,trust_generation,
    previous_certificate,previous_key_id,new_key_id,csr_digest,intent_digest,approver_id,approver_session_id,
    mfa_challenge_id,expires_at,enrollment_id,quarantine_incident_id)
SELECT e.org_id,gen_random_uuid(),e.agent_id,'return',a.enrollment_generation,a.trust_generation,
    $3,sha256(a.delivery_public_key),sha256(e.delivery_public_key),e.csr_fingerprint,$4,$5,$6,$7,e.expires_at,e.id,$8
FROM enrollments e
JOIN agents a ON (a.org_id,a.id,a.trust_generation)=(e.org_id,e.agent_id,e.trust_generation)
WHERE e.org_id=$1 AND e.id=$2 AND e.phase='Approved' AND a.revoked_at IS NULL`,
		rows.org(), enrollment, certificate[:], input.Intent[:], postgresID(work.ID(input.Session.Subject)),
		postgresID(input.Session.ID), postgresID(work.ID(receipt.ChallengeID)), incident)
	return affected("could not record the return approval", tag.RowsAffected(), err)
}

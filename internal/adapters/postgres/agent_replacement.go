package postgres

import (
	"bytes"
	"context"
	"errors"
	"time"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type ReplacementApprovalRow struct {
	ID, Approver, MFA                   work.ID
	NewKey, Intent, Certificate, OldKey work.Digest
	CSR                                 work.Digest
	ExpiresAt, ConsumedMFA              time.Time
	Enrollment, Trust                   uint64
	// Request is the approved return request and Incident the quarantine its approval released.
	Request, Incident work.ID
}

// FindReplacementApproval refuses to choose implicitly between approvals.
func (tx *AgentTx) FindReplacementApproval(ctx context.Context, identity AgentIdentityRow, purpose string, key, csr []byte) (work.ID, error) {
	rows, err := tx.tx.Query(ctx, `
SELECT id FROM agent_replacement_approvals
WHERE org_id=$1 AND agent_id=$2 AND purpose=$3 AND trust_generation=$4 AND enrollment_generation=$5
  AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at > statement_timestamp()
  AND ($6::bytea IS NULL OR new_key_id=$6)
  AND ($7::bytea IS NULL OR csr_digest=$7)
LIMIT 2`, postgresID(tx.scope.Org), postgresID(tx.scope.Agent), purpose,
		signedStepGeneration(identity.Trust), signedStepGeneration(identity.Enrollment), key, csr)
	if err != nil {
		return work.ID{}, databaseError("could not find agent replacement approval", err)
	}
	slot, err := pgx.CollectExactlyOneRow(rows, pgx.RowTo[pgtype.UUID])
	if errors.Is(err, pgx.ErrTooManyRows) {
		return work.ID{}, ErrNotFound
	}
	return slot.Bytes, rowError("could not select agent replacement approval", err)
}

func (tx *AgentTx) ReplacementApproval(ctx context.Context, id work.ID, purpose string) (ReplacementApprovalRow, error) {
	var row ReplacementApprovalRow
	approver, session, err := tx.bindReplacementApprover(ctx, id)
	if err != nil {
		return row, err
	}
	var mfa, request, incident pgtype.UUID
	var key, intent, certificate, oldKey, csr []byte
	var enrollment, trust int64
	err = tx.tx.QueryRow(ctx, replacementApproval, postgresID(tx.scope.Org), postgresID(tx.scope.Agent), postgresID(id), purpose, approver, session).
		Scan(&mfa, &key, &intent, &certificate, &oldKey, &csr,
			&row.ExpiresAt, &row.ConsumedMFA, &enrollment, &trust, &request, &incident)
	if err != nil {
		return row, rowError("could not validate agent replacement approval", err)
	}
	row.ID, row.Approver, row.MFA, row.Request, row.Incident = id, approver.Bytes, mfa.Bytes, request.Bytes, incident.Bytes
	row.NewKey, row.Intent, row.Certificate, row.OldKey = digestValue(key), digestValue(intent), digestValue(certificate), digestValue(oldKey)
	row.CSR, row.Enrollment, row.Trust = digestValue(csr), unsignedCounter(enrollment), unsignedCounter(trust)
	return row, nil
}

// replacementApproval joins an approval to its human and consumed step-up proof. A return approval
// must also name the request that a person approved with the same proof, for the same CSR and
// sealing key, and may issue only when no quarantine of the identity is open: the one it names was
// released by its own proof.
const replacementApproval = `
SELECT ap.mfa_challenge_id, ap.new_key_id::bytea, ap.intent_digest::bytea,
       ap.previous_certificate::bytea, ap.previous_key_id::bytea, ap.csr_digest::bytea,
       ap.expires_at, mfa.consumed_at, ap.enrollment_generation::bigint, ap.trust_generation::bigint,
       ap.enrollment_id, ap.quarantine_incident_id
FROM agent_replacement_approvals AS ap
JOIN mfa_consumptions AS mfa ON (mfa.challenge_id,mfa.session_id)=(ap.mfa_challenge_id,ap.approver_session_id)
JOIN human_sessions AS hs ON hs.id=mfa.session_id AND hs.user_id=ap.approver_id
JOIN memberships AS mem ON mem.org_id=ap.org_id AND mem.user_id=ap.approver_id
JOIN users AS u ON u.id=ap.approver_id AND u.credential_generation=hs.credential_generation
LEFT JOIN enrollments AS e ON (e.org_id,e.id)=(ap.org_id,ap.enrollment_id)
LEFT JOIN enrollment_decisions AS d ON (d.org_id,d.enrollment_id)=(e.org_id,e.id)
WHERE ap.org_id=$1 AND ap.agent_id=$2 AND ap.id=$3 AND ap.purpose=$4
  AND ap.consumed_at IS NULL AND ap.revoked_at IS NULL AND ap.expires_at>statement_timestamp()
  AND mfa.action_intent_digest=ap.intent_digest
  AND mfa.action=CASE WHEN ap.purpose='rotate' THEN 'approveApproval' ELSE 'approveEnrollment' END
  AND mem.role='admin' AND mem.revoked_at IS NULL AND u.disabled_at IS NULL
  AND hs.revoked_at IS NULL AND hs.expires_at>statement_timestamp() AND hs.trust_generation=ap.trust_generation
  AND ap.approver_id=$5 AND ap.approver_session_id=$6
  AND (ap.purpose='rotate' OR (
      e.agent_id=ap.agent_id AND e.phase='Approved' AND e.revoked_at IS NULL AND e.expires_at>statement_timestamp()
      AND e.trust_generation=ap.trust_generation AND e.csr_fingerprint=ap.csr_digest
      AND sha256(e.delivery_public_key)=ap.new_key_id
      AND d.mfa_challenge_id=ap.mfa_challenge_id AND d.approver_id=ap.approver_id AND d.csr_fingerprint=ap.csr_digest
      AND NOT EXISTS (
          SELECT FROM agent_identity_quarantines AS q
          WHERE (q.org_id,q.agent_id,q.enrollment_generation,q.trust_generation)
              =(ap.org_id,ap.agent_id,ap.enrollment_generation,ap.trust_generation)
            AND q.released_at IS NULL)
      AND (ap.quarantine_incident_id IS NULL OR EXISTS (
          SELECT FROM agent_identity_quarantines AS q
          WHERE (q.org_id,q.incident_id,q.agent_id)=(ap.org_id,ap.quarantine_incident_id,ap.agent_id)
            AND q.release_mfa_challenge_id=ap.mfa_challenge_id))))
FOR UPDATE OF ap`

func (tx *AgentTx) bindReplacementApprover(ctx context.Context, approval work.ID) (pgtype.UUID, pgtype.UUID, error) {
	var approver, session pgtype.UUID
	err := tx.tx.QueryRow(ctx, `
SELECT approver_id, approver_session_id FROM agent_replacement_approvals
WHERE org_id=$1 AND agent_id=$2 AND id=$3`, postgresID(tx.scope.Org), postgresID(tx.scope.Agent), postgresID(approval)).
		Scan(&approver, &session)
	if err != nil {
		return approver, session, rowError("could not read replacement approver", err)
	}
	q := sqlgen.New(tx.tx)
	if err := q.BindIdentitySubject(ctx, approver); err != nil {
		return approver, session, databaseError("could not bind replacement approver", err)
	}
	err = q.BindIdentitySession(ctx, session)
	return approver, session, databaseError("could not bind replacement step-up", err)
}

type ReplacementChallengeRow struct {
	ID, Approval, MFA                         work.ID
	Purpose                                   string
	Nonce, NonceMAC, IdentityKey, Certificate work.Digest
	PreviousKey, ResultKey, ResultCSR         work.Digest
	Enrollment, Trust, ResultEnrollment       uint64
	ExpiresAt                                 time.Time
	Consumed                                  bool
	CertificateResult                         AgentCertificateRow
}

func (tx *AgentTx) PutReplacementChallenge(ctx context.Context, row ReplacementChallengeRow) error {
	_, err := tx.tx.Exec(ctx, `
INSERT INTO agent_return_challenges (org_id,id,agent_id,nonce_mac,expires_at,purpose,challenge_nonce,
    bound_identity_key,bound_certificate,bound_key_id,bound_enrollment_generation,bound_trust_generation,approval_id,approval_mfa)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`, postgresID(tx.scope.Org), postgresID(row.ID),
		postgresID(tx.scope.Agent), row.NonceMAC[:], row.ExpiresAt, row.Purpose, row.Nonce[:], row.IdentityKey[:],
		row.Certificate[:], row.PreviousKey[:], signedStepGeneration(row.Enrollment), signedStepGeneration(row.Trust),
		postgresID(row.Approval), postgresID(row.MFA))
	return databaseError("could not persist agent replacement challenge", err)
}

func (tx *AgentTx) ReplacementChallenge(ctx context.Context, id work.ID) (ReplacementChallengeRow, error) {
	var row ReplacementChallengeRow
	var approval, mfa pgtype.UUID
	var nonce, nonceMAC, identityKey, certificate, previousKey, resultKey, resultCSR []byte
	var enrollment, trust int64
	var resultEnrollment pgtype.Int8
	var expiry pgtype.Timestamptz
	err := tx.tx.QueryRow(ctx, `
SELECT ch.purpose,ch.challenge_nonce,ch.nonce_mac::bytea,ch.bound_identity_key,ch.bound_certificate::bytea,ch.bound_key_id::bytea,
       ch.bound_enrollment_generation::bigint,ch.bound_trust_generation::bigint,ch.approval_id,ch.approval_mfa,
       ch.expires_at,ch.consumed_at IS NOT NULL,ch.completed_key_id::bytea,ch.completed_enrollment_generation::bigint,
       ch.result_csr_digest::bytea,c.certificate_chain_der,c.expires_at
FROM agent_return_challenges AS ch LEFT JOIN agent_certificates AS c
  ON (c.org_id,c.agent_id,c.serial)=(ch.org_id,ch.agent_id,ch.result_certificate_serial) AND c.revoked_at IS NULL
WHERE ch.org_id=$1 AND ch.agent_id=$2 AND ch.id=$3 AND ch.purpose IS NOT NULL`, postgresID(tx.scope.Org),
		postgresID(tx.scope.Agent), postgresID(id)).
		Scan(&row.Purpose, &nonce, &nonceMAC, &identityKey, &certificate, &previousKey, &enrollment, &trust,
			&approval, &mfa, &row.ExpiresAt, &row.Consumed, &resultKey, &resultEnrollment, &resultCSR,
			&row.CertificateResult.Chain, &expiry)
	if err != nil {
		return row, rowError("could not read agent replacement challenge", err)
	}
	row.ID, row.Approval, row.MFA = id, approval.Bytes, mfa.Bytes
	row.Nonce, row.NonceMAC, row.IdentityKey = digestValue(nonce), digestValue(nonceMAC), digestValue(identityKey)
	row.Certificate, row.PreviousKey = digestValue(certificate), digestValue(previousKey)
	row.Enrollment, row.Trust, row.ResultEnrollment = unsignedCounter(enrollment), unsignedCounter(trust), unsignedCounter(resultEnrollment.Int64)
	row.ResultKey, row.ResultCSR, row.CertificateResult.ExpiresAt = digestValue(resultKey), digestValue(resultCSR), expiry.Time
	return row, nil
}

func (tx *AgentTx) SealingKeyUsed(ctx context.Context, key work.Digest) (bool, error) {
	_, err := tx.tx.Exec(ctx, `
SELECT pg_advisory_xact_lock(hashtextextended('codename.agent.sealing-key:' || $1::uuid::text || encode($2::bytea,'hex'),0))`,
		postgresID(tx.scope.Org), key[:])
	if err != nil {
		return false, databaseError("could not lock sealing key binding", err)
	}
	var used bool
	err = tx.tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM agent_sealing_keys WHERE org_id=$1 AND key_id=$2)`,
		postgresID(tx.scope.Org), key[:]).Scan(&used)
	return used, databaseError("could not check prior sealing key binding", err)
}

// ReturnRequestRow is the verified CSR and new sealing key of an expired agent's return request.
type ReturnRequestRow struct {
	CSR       []byte
	CSRDigest work.Digest
	SealKey   [32]byte
	Lifetime  time.Duration
}

// RecordReturnRequest keeps one open return request per agent (enrollments_open_return). It returns
// the live request for the same CSR and sealing key, closes an expired one, and otherwise records a
// Pending enrollment of the agent's target, roles and trust generation for approveEnrollment.
func (tx *AgentTx) RecordReturnRequest(ctx context.Context, identity AgentIdentityRow, request ReturnRequestRow) (work.ID, error) {
	org, agent := postgresID(tx.scope.Org), postgresID(tx.scope.Agent)
	var open pgtype.UUID
	var csr, key []byte
	var live bool
	err := tx.tx.QueryRow(ctx, `
SELECT id, csr_fingerprint::bytea, delivery_public_key, expires_at>statement_timestamp()
FROM enrollments WHERE org_id=$1 AND agent_id=$2 AND phase='Pending' AND revoked_at IS NULL
FOR UPDATE`, org, agent).Scan(&open, &csr, &key, &live)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return work.ID{}, databaseError("could not read the open agent return request", err)
	case !live:
		tag, err := tx.tx.Exec(ctx, `
UPDATE enrollments SET revoked_at=statement_timestamp()
WHERE org_id=$1 AND id=$2 AND agent_id=$3 AND phase='Pending' AND revoked_at IS NULL AND expires_at<=statement_timestamp()`,
			org, open, agent)
		if err := requireWrite(tag.RowsAffected(), err); err != nil {
			return work.ID{}, err
		}
	case bytes.Equal(csr, request.CSRDigest[:]) && bytes.Equal(key, request.SealKey[:]):
		return open.Bytes, nil
	default:
		// A live request for another CSR or sealing key stays until it expires or a person revokes it.
		return work.ID{}, ErrNotFound
	}
	var id pgtype.UUID
	err = tx.tx.QueryRow(ctx, `
WITH request AS (SELECT gen_random_uuid() AS id)
INSERT INTO enrollments (org_id,id,target_id,agent_id,requested_roles,token_mac,consumed_at,csr_fingerprint,csr_der,
    delivery_public_key,trust_generation,expires_at,phase)
SELECT $1,request.id,$3,$2,$4::text[]::agent_role[],
    sha256(convert_to('codename/return-request/v1:' || request.id::text,'UTF8')),statement_timestamp(),$5,$6,$7,$8,
    statement_timestamp()+make_interval(secs => $9),'Pending'
FROM request RETURNING id`, org, agent, postgresID(identity.Target), identity.RoleNames, request.CSRDigest[:], request.CSR,
		request.SealKey[:], signedStepGeneration(identity.Trust), request.Lifetime.Seconds()).Scan(&id)
	if err != nil {
		return work.ID{}, databaseError("could not record the agent return request", err)
	}
	return id.Bytes, nil
}

type CompleteReplacement struct {
	Challenge, Approval work.ID
	KeyID, CSR          work.Digest
	Key                 [32]byte
	Enrollment          uint64
	Certificate         AgentCertificateRow
	Now                 time.Time
}

func (tx *AgentTx) CompleteReplacement(ctx context.Context, identity AgentIdentityRow, result CompleteReplacement) error {
	if err := tx.consumeReplacementApproval(ctx, identity, result); err != nil {
		return err
	}
	if err := tx.replaceSealingKey(ctx, identity, result); err != nil {
		return err
	}
	if len(result.Certificate.Serial) != 0 {
		if err := tx.insertReturnCertificate(ctx, identity, result); err != nil {
			return err
		}
		if err := tx.carryReturnCheckpoint(ctx, identity, result); err != nil {
			return err
		}
	}
	var csr []byte
	if result.CSR != (work.Digest{}) {
		csr = result.CSR[:]
	}
	tag, err := tx.tx.Exec(ctx, `
UPDATE agent_return_challenges
SET consumed_at=$4, approval_id=$5, completed_key_id=$6, completed_enrollment_generation=$7, result_csr_digest=$8, result_certificate_serial=$9
WHERE org_id=$1 AND agent_id=$2 AND id=$3 AND consumed_at IS NULL AND expires_at>$4`, postgresID(tx.scope.Org),
		postgresID(tx.scope.Agent), postgresID(result.Challenge), result.Now, postgresID(result.Approval), result.KeyID[:],
		signedStepGeneration(result.Enrollment), csr, result.Certificate.Serial)
	return requireWrite(tag.RowsAffected(), err)
}

func (tx *AgentTx) consumeReplacementApproval(ctx context.Context, identity AgentIdentityRow, result CompleteReplacement) error {
	tag, err := tx.tx.Exec(ctx, `
UPDATE agent_replacement_approvals SET consumed_at=$4
WHERE org_id=$1 AND agent_id=$2 AND id=$3 AND expires_at>$4 AND consumed_at IS NULL AND revoked_at IS NULL
    AND previous_key_id=$5 AND new_key_id=$6 AND trust_generation=$7 AND enrollment_generation=$8`, postgresID(tx.scope.Org),
		postgresID(tx.scope.Agent), postgresID(result.Approval), result.Now, identity.SealID[:], result.KeyID[:],
		signedStepGeneration(identity.Trust), signedStepGeneration(identity.Enrollment))
	return requireWrite(tag.RowsAffected(), err)
}

func (tx *AgentTx) replaceSealingKey(ctx context.Context, identity AgentIdentityRow, result CompleteReplacement) error {
	org, agent := postgresID(tx.scope.Org), postgresID(tx.scope.Agent)
	tag, err := tx.tx.Exec(ctx, `
UPDATE agent_sealing_keys SET retired_at=$5
WHERE org_id=$1 AND agent_id=$2 AND enrollment_generation=$3 AND key_id=$4 AND retired_at IS NULL AND revoked_at IS NULL`,
		org, agent, signedStepGeneration(identity.Enrollment), identity.SealID[:], result.Now)
	if err := requireWrite(tag.RowsAffected(), err); err != nil {
		return err
	}
	_, err = tx.tx.Exec(ctx, `
INSERT INTO agent_sealing_keys (org_id,agent_id,enrollment_generation,key_id,public_key,bound_at)
VALUES ($1,$2,$3,$4,$5,$6)`, org, agent, signedStepGeneration(result.Enrollment), result.KeyID[:], result.Key[:], result.Now)
	if err != nil {
		return databaseError("could not persist replacement sealing key", err)
	}
	tag, err = tx.tx.Exec(ctx, `
UPDATE agents SET delivery_public_key=$3, enrollment_generation=$4
WHERE org_id=$1 AND id=$2 AND revoked_at IS NULL AND enrollment_generation=$5`, org, agent, result.Key[:],
		signedStepGeneration(result.Enrollment), signedStepGeneration(identity.Enrollment))
	return requireWrite(tag.RowsAffected(), err)
}

func (tx *AgentTx) insertReturnCertificate(ctx context.Context, identity AgentIdentityRow, result CompleteReplacement) error {
	cert := result.Certificate
	_, err := tx.tx.Exec(ctx, `
INSERT INTO agent_certificates (org_id,agent_id,serial,trust_generation,enrollment_generation,certificate_chain_der,issued_at,expires_at,activated_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, postgresID(tx.scope.Org), postgresID(tx.scope.Agent), cert.Serial,
		signedStepGeneration(identity.Trust), signedStepGeneration(result.Enrollment), cert.Chain, cert.IssuedAt, cert.ExpiresAt, result.Now)
	return databaseError("could not persist agent return certificate", err)
}

func (tx *AgentTx) carryReturnCheckpoint(ctx context.Context, identity AgentIdentityRow, result CompleteReplacement) error {
	// Preserve the confirmed journal while invalidating the previous live session.
	_, err := tx.tx.Exec(ctx, `
UPDATE agent_progress_checkpoints
SET enrollment_generation=$3, active_session_id=gen_random_uuid(), observed_at=$4,
    journal_proven_counter=NULL, journal_proven_at=NULL,
    session_live_until=NULL, session_remote_address=NULL, session_heartbeat_at=NULL, session_lease_acknowledged=false,
    renewal_replay_session=NULL, renewal_replay_for=NULL, renewal_replay_until=NULL, renewal_replay_through=NULL, renewal_replay_after=NULL
WHERE org_id=$1 AND agent_id=$2 AND enrollment_generation=$5 AND trust_generation=$6`,
		postgresID(tx.scope.Org), postgresID(tx.scope.Agent), signedStepGeneration(result.Enrollment), result.Now,
		signedStepGeneration(identity.Enrollment), signedStepGeneration(identity.Trust))
	return databaseError("could not retain the committed journal across return", err)
}

func (s *Store) RecordEnrollmentAttempt(ctx context.Context, installation work.ID, procedure string, admitted bool) error {
	if s.role != Signer || installation == (work.ID{}) {
		return ErrTenantScope
	}
	return s.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := sqlgen.New(tx).BindInstallation(ctx, postgresID(installation)); err != nil {
			return databaseError("could not bind enrollment audit", err)
		}
		_, err := tx.Exec(ctx, `
INSERT INTO installation_audit (installation_id,request_id,action,decision,safe_fields)
VALUES ($1,gen_random_uuid(),'agent.enrollment.intake',CASE WHEN $2 THEN 'allowed' ELSE 'denied' END,
    jsonb_build_object('procedure',$3::text))`, postgresID(installation), admitted, procedure)
		return databaseError("could not audit enrollment intake", err)
	})
}

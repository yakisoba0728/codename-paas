package postgres

import (
	"context"
	"errors"
	"time"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type AgentEnrollmentRow struct {
	Org, ID, Target, Agent work.ID
	Roles                  []string
	Trust                  uint64
	IssuedAt, ExpiresAt    time.Time
	Phase, Runtime         string
	Used, Revoked          bool
	CSR, SealKey           []byte
	CSRDigest              work.Digest
}

type EnrollmentTx struct {
	agent *AgentTx
	id    work.ID
}

// LocateEnrollment resolves a MAC in the API role before the signer reads the scoped ID.
func (s *Store) LocateEnrollment(ctx context.Context, installation work.ID, mac work.Digest) (ports.EnrollmentKey, error) {
	if s.role != API || installation == (work.ID{}) || mac == (work.Digest{}) {
		return ports.EnrollmentKey{}, ErrTenantScope
	}
	var org, enrollment pgtype.UUID
	err := s.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		q := sqlgen.New(tx)
		if err := q.BindCredentialMAC(ctx, mac[:]); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT org_id,enrollment_id FROM enrollment_token_index WHERE token_mac=$1`, mac[:]).
			Scan(&org, &enrollment); err != nil {
			return rowError("could not locate scoped enrollment token", err)
		}
		scope := sqlgen.BindWorkerScopeParams{OrgID: org, InstallationID: postgresID(installation)}
		if err := q.BindWorkerScope(ctx, scope); err != nil {
			return err
		}
		var found bool
		err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM organizations WHERE (id,installation_id)=($1,$2))`,
			scope.OrgID, scope.InstallationID).Scan(&found)
		if err == nil && !found {
			return ErrNotFound
		}
		return databaseError("could not verify enrollment installation", err)
	})
	if err != nil {
		return ports.EnrollmentKey{}, err
	}
	return ports.EnrollmentKey{OrganizationID: org.Bytes, EnrollmentID: enrollment.Bytes}, nil
}

func (s *Store) InEnrollment(ctx context.Context, installation work.ID, key ports.EnrollmentKey, run func(*EnrollmentTx) error) error {
	scope := AgentScope{Installation: installation, Org: key.OrganizationID, Agent: key.EnrollmentID}
	return s.InAgentTx(ctx, scope, false, func(tx *AgentTx) error {
		id := postgresID(key.EnrollmentID)
		if _, err := tx.tx.Exec(ctx, `SELECT set_config('app.lookup_enrollment',$1::uuid::text,true)`, id); err != nil {
			return err
		}
		var org pgtype.UUID
		if err := tx.tx.QueryRow(ctx, `SELECT org_id FROM enrollment_token_index WHERE org_id=$1 AND enrollment_id=$2`,
			postgresID(key.OrganizationID), id).Scan(&org); err != nil {
			return rowError("could not locate enrollment", err)
		}
		if org.Bytes != key.OrganizationID {
			return ErrTenantScope
		}
		return run(&EnrollmentTx{agent: tx, id: key.EnrollmentID})
	})
}

// Read reads the first enrollment that the token names: one agent role that its target runs now, the
// workload, edge or builder agent of a Docker server or the connector of a cluster (D-028).
func (t *EnrollmentTx) Read(ctx context.Context) (AgentEnrollmentRow, error) {
	var row AgentEnrollmentRow
	var target, agent pgtype.UUID
	var trust int64
	var issued pgtype.Timestamptz
	var digest []byte
	err := t.agent.tx.QueryRow(ctx, `
SELECT e.target_id,e.agent_id,e.requested_roles::text[],e.trust_generation::bigint,e.phase,t.runtime::text,e.issued_at,e.expires_at,
    e.consumed_at IS NOT NULL,e.revoked_at IS NOT NULL,e.csr_der,e.csr_fingerprint::bytea,e.delivery_public_key
FROM enrollments e
JOIN organizations o ON o.id=e.org_id AND o.installation_id=$3
JOIN targets t ON (t.org_id,t.id)=(e.org_id,e.target_id)
LEFT JOIN servers s ON (s.org_id,s.id)=(t.org_id,t.server_id)
LEFT JOIN clusters c ON (c.org_id,c.id)=(t.org_id,t.cluster_id)
WHERE e.org_id=$1 AND e.id=$2 AND (
    (t.runtime='docker' AND s.decommissioned_at IS NULL AND e.requested_roles <@ s.roles AND e.requested_roles IN
        (ARRAY['workload']::agent_role[], ARRAY['edge']::agent_role[], ARRAY['builder']::agent_role[]))
 OR (t.runtime='kubernetes' AND c.id IS NOT NULL AND c.decommissioned_at IS NULL AND e.requested_roles=ARRAY['cluster-connector']::agent_role[]))
FOR UPDATE OF e`, postgresID(t.agent.scope.Org), postgresID(t.id), postgresID(t.agent.scope.Installation)).
		Scan(&target, &agent, &row.Roles, &trust, &row.Phase, &row.Runtime, &issued, &row.ExpiresAt, &row.Used, &row.Revoked, &row.CSR, &digest, &row.SealKey)
	if err != nil {
		return row, rowError("could not read registration", err)
	}
	row.Org, row.ID, row.Target, row.Agent = t.agent.scope.Org, t.id, target.Bytes, agent.Bytes
	row.Trust, row.IssuedAt, row.CSRDigest = unsignedCounter(trust), issued.Time, digestValue(digest)
	return row, nil
}

func (tx *AgentTx) EnrollmentInstallState(ctx context.Context) (work.Generation, bool, error) {
	var generation int64
	var held bool
	err := tx.tx.QueryRow(ctx, `
SELECT trust_generation::bigint, issuance_locked OR restore_locked OR upgrade_failed_locked
FROM installations WHERE id=$1`, postgresID(tx.scope.Installation)).Scan(&generation, &held)
	return work.Generation(unsignedCounter(generation)), held, rowError("could not verify registration trust state", err)
}

func (t *EnrollmentTx) Installation(ctx context.Context) (work.Generation, bool, error) {
	return t.agent.EnrollmentInstallState(ctx)
}

type EnrollmentChallengeRow struct {
	ID                   work.ID
	Nonce, NonceMAC, CSR work.Digest
	IdentityKey, Token   work.Digest
	ExpiresAt            time.Time
	Consumed             bool
}

func (t *EnrollmentTx) PutChallenge(ctx context.Context, row EnrollmentChallengeRow) error {
	_, err := t.agent.tx.Exec(ctx, `
INSERT INTO agent_enrollment_challenges (org_id,enrollment_id,id,nonce,nonce_mac,csr_digest,identity_key,token_digest,expires_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, postgresID(t.agent.scope.Org), postgresID(t.id), postgresID(row.ID),
		row.Nonce[:], row.NonceMAC[:], row.CSR[:], row.IdentityKey[:], row.Token[:], row.ExpiresAt)
	return databaseError("could not persist enrollment challenge", err)
}

func (t *EnrollmentTx) Challenge(ctx context.Context, id work.ID) (EnrollmentChallengeRow, error) {
	var row EnrollmentChallengeRow
	var nonce, mac, csr, key, token []byte
	err := t.agent.tx.QueryRow(ctx, `
SELECT nonce,nonce_mac::bytea,csr_digest::bytea,identity_key,token_digest::bytea,expires_at,consumed_at IS NOT NULL
FROM agent_enrollment_challenges WHERE org_id=$1 AND enrollment_id=$2 AND id=$3`,
		postgresID(t.agent.scope.Org), postgresID(t.id), postgresID(id)).
		Scan(&nonce, &mac, &csr, &key, &token, &row.ExpiresAt, &row.Consumed)
	if err != nil {
		return row, rowError("could not read enrollment challenge", err)
	}
	row.ID, row.Nonce, row.NonceMAC, row.CSR = id, digestValue(nonce), digestValue(mac), digestValue(csr)
	row.IdentityKey, row.Token = digestValue(key), digestValue(token)
	return row, nil
}

func (t *EnrollmentTx) Accept(ctx context.Context, challenge work.ID, csr, digest, key []byte) error {
	org, enrollment := postgresID(t.agent.scope.Org), postgresID(t.id)
	tag, err := t.agent.tx.Exec(ctx, `
UPDATE agent_enrollment_challenges SET consumed_at=statement_timestamp()
WHERE org_id=$1 AND enrollment_id=$2 AND id=$3 AND consumed_at IS NULL AND expires_at>statement_timestamp()`,
		org, enrollment, postgresID(challenge))
	if err := requireWrite(tag.RowsAffected(), err); err != nil {
		return err
	}
	tag, err = t.agent.tx.Exec(ctx, `
UPDATE enrollments SET consumed_at=statement_timestamp(),csr_der=$3,csr_fingerprint=$4,delivery_public_key=$5
WHERE org_id=$1 AND id=$2 AND consumed_at IS NULL AND revoked_at IS NULL AND phase='Pending' AND expires_at>statement_timestamp()`,
		org, enrollment, csr, digest, key)
	return requireWrite(tag.RowsAffected(), err)
}

type InitialApprovalRow struct {
	Approver, MFA work.ID
	CSR, Intent   work.Digest
	ConsumedAt    time.Time
}

func (t *EnrollmentTx) Approval(ctx context.Context, enrollment AgentEnrollmentRow) (InitialApprovalRow, error) {
	var row InitialApprovalRow
	var approver, session, mfa pgtype.UUID
	var csr, intent []byte
	org, ref := postgresID(t.agent.scope.Org), postgresID(t.id)
	err := t.agent.tx.QueryRow(ctx, `
SELECT approver_id,approver_session_id FROM enrollment_decisions WHERE org_id=$1 AND enrollment_id=$2`, org, ref).
		Scan(&approver, &session)
	if err != nil {
		return row, rowError("could not read initial enrollment approval", err)
	}
	q := sqlgen.New(t.agent.tx)
	if err := q.BindIdentitySubject(ctx, approver); err != nil {
		return row, err
	}
	if err := q.BindIdentitySession(ctx, session); err != nil {
		return row, err
	}
	err = t.agent.tx.QueryRow(ctx, `
SELECT d.mfa_challenge_id,d.csr_fingerprint::bytea,m.action_intent_digest::bytea,m.consumed_at
FROM enrollment_decisions d
JOIN mfa_consumptions m ON (m.challenge_id,m.session_id)=(d.mfa_challenge_id,d.approver_session_id)
JOIN human_sessions hs ON (hs.id,hs.user_id)=(m.session_id,d.approver_id)
JOIN users u ON u.id=hs.user_id AND u.credential_generation=hs.credential_generation
JOIN memberships mem ON (mem.org_id,mem.user_id)=(d.org_id,d.approver_id)
WHERE d.org_id=$1 AND d.enrollment_id=$2 AND d.approver_id=$3 AND d.approver_session_id=$4 AND d.mfa_at=m.consumed_at
    AND m.action='approveEnrollment' AND m.action_intent_digest IS NOT NULL
    AND hs.trust_generation=$5 AND hs.revoked_at IS NULL AND hs.expires_at>statement_timestamp()
    AND mem.role='admin' AND mem.revoked_at IS NULL AND u.disabled_at IS NULL`,
		org, ref, approver, session, signedStepGeneration(enrollment.Trust)).Scan(&mfa, &csr, &intent, &row.ConsumedAt)
	if err != nil {
		return row, rowError("could not verify the initial approval MFA", err)
	}
	row.Approver, row.MFA, row.CSR, row.Intent = approver.Bytes, mfa.Bytes, digestValue(csr), digestValue(intent)
	return row, nil
}

func (t *EnrollmentTx) SealingKeyUsed(ctx context.Context, key work.Digest) (bool, error) {
	return t.agent.SealingKeyUsed(ctx, key)
}

func (t *EnrollmentTx) Issue(ctx context.Context, enrollment AgentEnrollmentRow, public, key, keyID []byte, cert AgentCertificateRow) error {
	org, agent := postgresID(t.agent.scope.Org), postgresID(t.id)
	_, err := t.agent.tx.Exec(ctx, `
INSERT INTO agents (org_id,id,target_id,approved_roles,public_key_fingerprint,delivery_public_key,enrollment_generation,trust_generation,approved_at)
VALUES ($1,$2,$3,$7::text[]::agent_role[],$4,$5,1,$6,statement_timestamp())`, org, agent,
		postgresID(enrollment.Target), public, key, signedStepGeneration(enrollment.Trust), enrollment.Roles)
	if err != nil {
		return databaseError("could not persist first enrolled identity", err)
	}
	_, err = t.agent.tx.Exec(ctx, `
INSERT INTO agent_sealing_keys (org_id,agent_id,enrollment_generation,key_id,public_key) VALUES ($1,$2,1,$3,$4)`, org, agent, keyID, key)
	if err != nil {
		return databaseError("could not persist first enrolled seal", err)
	}
	// The signer stamps issued_at with its clock cut to the second, after this
	// transaction began: the column default (the transaction's start) can fall
	// before it across a second boundary and break activated_at >= issued_at.
	_, err = t.agent.tx.Exec(ctx, `
INSERT INTO agent_certificates (org_id,agent_id,serial,trust_generation,enrollment_generation,certificate_chain_der,issued_at,expires_at,activated_at)
VALUES ($1,$2,$3,$4,1,$5,$6,$7,greatest(statement_timestamp(),$6::timestamptz))`, org, agent, cert.Serial,
		signedStepGeneration(enrollment.Trust), cert.Chain, cert.IssuedAt, cert.ExpiresAt)
	if err != nil {
		return databaseError("could not persist first enrollment certificate", err)
	}
	tag, err := t.agent.tx.Exec(ctx, `
UPDATE enrollments SET agent_id=$2 WHERE org_id=$1 AND id=$2 AND phase='Approved' AND agent_id IS NULL AND revoked_at IS NULL`, org, agent)
	return requireWrite(tag.RowsAffected(), err)
}

func (t *EnrollmentTx) IssuedCertificate(ctx context.Context) (AgentCertificateRow, uint64, error) {
	var result AgentCertificateRow
	var enrollment int64
	err := t.agent.tx.QueryRow(ctx, `
SELECT c.certificate_chain_der,c.expires_at,a.enrollment_generation::bigint
FROM agents a
JOIN LATERAL (
    SELECT certificate_chain_der,expires_at,revoked_at FROM agent_certificates
    WHERE (org_id,agent_id,enrollment_generation,trust_generation)=(a.org_id,a.id,a.enrollment_generation,a.trust_generation)
      AND activated_at IS NOT NULL ORDER BY activated_at DESC,issued_at DESC,serial DESC LIMIT 1
) c ON c.revoked_at IS NULL
WHERE a.org_id=$1 AND a.id=$2 AND a.revoked_at IS NULL AND a.enrollment_generation=1`,
		postgresID(t.agent.scope.Org), postgresID(t.id)).Scan(&result.Chain, &result.ExpiresAt, &enrollment)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, 0, ErrNotFound
	}
	return result, unsignedCounter(enrollment), databaseError("could not read first enrollment certificate", err)
}

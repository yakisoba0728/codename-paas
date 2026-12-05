package postgres

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

const liveReceiptAuthority = `
SELECT i.resource_id, i.resource_generation::bigint, i.resource_fence::bigint,
       c.certificate_chain_der, a.public_key_fingerprint::bytea,
       (i.role IN ('edge', 'cluster-connector') AND i.authorized_action = 'ApplyRoute'), (i.authorized_action = 'RunBuild'),
       p.active_session_id <> $14
FROM step_signing_intents AS i
JOIN signed_envelopes AS e USING (org_id, operation_id, step_no, sequence_no)
JOIN agents AS a ON (a.org_id, a.id, a.target_id) = (i.org_id, i.agent_id, i.target_id)
JOIN agent_progress_checkpoints AS p ON (p.org_id, p.agent_id) = (i.org_id, i.agent_id)
JOIN organizations AS o ON o.id = i.org_id
JOIN installations AS installation ON installation.id = o.installation_id
JOIN agent_certificates AS c ON (c.org_id, c.agent_id) = (i.org_id, i.agent_id)
    AND c.activated_at IS NOT NULL
WHERE i.org_id = $1 AND i.operation_id = $2 AND i.step_no = $3 AND i.sequence_no = $4
  AND i.agent_id = $5 AND i.target_id = $6 AND i.work_digest = $7
  AND i.trust_generation = $8 AND i.enrollment_generation = $9 AND i.attempt = $10
  AND i.lease_fence = $11 AND i.resource_generation = $12 AND i.resource_fence = $13
  AND (p.active_session_id = $14 OR (
      p.renewal_replay_session = $14 AND p.renewal_replay_for = p.active_session_id
      AND p.renewal_replay_until > statement_timestamp()
      AND $17 > p.renewal_replay_after AND $17 <= p.renewal_replay_through
  ))
  AND p.trust_generation = i.trust_generation
  AND p.enrollment_generation = i.enrollment_generation
  AND a.approved_at IS NOT NULL AND a.revoked_at IS NULL
  AND a.trust_generation = i.trust_generation AND a.enrollment_generation = i.enrollment_generation
  AND c.trust_generation = i.trust_generation AND c.enrollment_generation = i.enrollment_generation
  AND c.revoked_at IS NULL AND c.issued_at <= statement_timestamp() AND c.expires_at > statement_timestamp()
  AND installation.id = $15 AND installation.trust_generation = i.trust_generation
  AND NOT (installation.restore_locked OR installation.upgrade_failed_locked)
  AND (NOT installation.issuance_locked OR installation.issuance_lock_reason = 'cp-history-regressed')
  AND (
    EXISTS (
      SELECT FROM work_receipts AS r
      WHERE (r.org_id, r.operation_id, r.step_no, r.sequence_no) = (i.org_id, i.operation_id, i.step_no, i.sequence_no)
        AND r.phase = $16 AND r.report_counter = $17
    ) OR (
      EXISTS (
        SELECT FROM resource_fences AS f
        WHERE (f.org_id, f.target_id, f.resource_id) = (i.org_id, i.target_id, i.resource_id)
          AND f.resource_generation = i.resource_generation AND f.fence_token = i.resource_fence AND f.work_digest = i.work_digest
        FOR SHARE OF f
      ) AND $17 = 1 + COALESCE((
        SELECT max(r.report_counter) FROM work_receipts AS r
        JOIN step_signing_intents AS previous USING (org_id, operation_id, step_no, sequence_no)
        WHERE r.org_id = i.org_id AND r.agent_id = i.agent_id AND previous.trust_generation = i.trust_generation
          AND previous.enrollment_generation = i.enrollment_generation
      ), 0) AND ($16 = 'Accepted' OR EXISTS (
        SELECT FROM work_receipts AS r
        WHERE (r.org_id, r.operation_id, r.step_no, r.sequence_no) = (i.org_id, i.operation_id, i.step_no, i.sequence_no)
          AND r.phase = 'Accepted'
      ))
    )
  )
ORDER BY c.issued_at DESC, c.serial DESC LIMIT 1`

func (tx *tenantTx) ReceiptAuthority(ctx context.Context, org ports.ID, attempt ports.ReceiptLookup) (ports.ReceiptAuthority, error) {
	if tx.raw == nil || tx.store.role != Worker || org != tx.session.Scope().Ref().OrganizationID {
		return ports.ReceiptAuthority{}, ErrTenantScope
	}
	if err := tx.queries.ShareTrustLock(ctx, postgresID(tx.store.installation)); err != nil {
		return ports.ReceiptAuthority{}, databaseError("could not lock receipt trust", err)
	}
	session := attempt.SessionID
	if err := lockAgentReceipts(ctx, tx.raw, org, attempt.AgentID); err != nil {
		return ports.ReceiptAuthority{}, err
	}
	var resource pgtype.UUID
	var generation, fence int64
	var route, build, replay bool
	var der, fingerprint []byte
	err := tx.raw.QueryRow(ctx, liveReceiptAuthority, postgresID(org), postgresID(ports.ID(attempt.OperationID)),
		signedStepNumber(uint32(attempt.Step)), signedStepGeneration(attempt.EnvelopeSequence), postgresID(attempt.AgentID), postgresID(attempt.TargetID),
		attempt.WorkDigest[:], signedStepGeneration(uint64(attempt.TrustGeneration)), signedStepGeneration(uint64(attempt.EnrollmentGeneration)), signedStepNumber(attempt.Attempt),
		signedStepGeneration(uint64(attempt.LeaseFence)), signedStepGeneration(uint64(attempt.ResourceGeneration)), signedStepGeneration(uint64(attempt.ResourceFence)), postgresID(session),
		postgresID(tx.store.installation), attempt.Phase, signedStepGeneration(attempt.ReportSequence)).Scan(&resource, &generation, &fence, &der, &fingerprint, &route, &build, &replay)
	if errors.Is(err, pgx.ErrNoRows) {
		return ports.ReceiptAuthority{}, errcode.AGENT003
	}
	if err != nil {
		return ports.ReceiptAuthority{}, databaseError("could not read receipt authority", err)
	}
	public, digest, err := certifiedIdentityKey(der, fingerprint)
	if err != nil {
		return ports.ReceiptAuthority{}, err
	}
	if replay {
		tx.renewalReceipt = &attempt
	}
	return ports.ReceiptAuthority{
		Session: ports.AgentSessionRef{SessionID: session, AgentID: attempt.AgentID,
			TrustGeneration: attempt.TrustGeneration, EnrollmentGeneration: attempt.EnrollmentGeneration},
		PublicKey: public, KeyID: hex.EncodeToString(digest[:]), Challenge: work.SessionChallenge(session),
		TargetID: attempt.TargetID, Route: route, Build: build, Resource: work.ResourceRef{ID: resource.Bytes, Generation: work.Generation(unsignedCounter(generation)), Fence: work.ResourceFence(unsignedCounter(fence))},
	}, nil
}

func certifiedIdentityKey(der, fingerprint []byte) ([ed25519.PublicKeySize]byte, work.Digest, error) {
	key, err := leafIdentityKey(der)
	digest := sha256.Sum256(key[:])
	if err != nil || len(fingerprint) != len(digest) || digest != work.Digest(fingerprint) {
		return [ed25519.PublicKeySize]byte{}, work.Digest{}, errcode.AGENT003
	}
	return key, digest, nil
}

func leafIdentityKey(der []byte) ([ed25519.PublicKeySize]byte, error) {
	certs, err := x509.ParseCertificates(der)
	if err != nil || len(certs) == 0 {
		return [ed25519.PublicKeySize]byte{}, errcode.AGENT003
	}
	key, ok := certs[0].PublicKey.(ed25519.PublicKey)
	if !ok || len(key) != ed25519.PublicKeySize {
		return [ed25519.PublicKeySize]byte{}, errcode.AGENT003
	}
	return [ed25519.PublicKeySize]byte(key), nil
}

func lockAgentReceipts(ctx context.Context, tx pgx.Tx, org, agent ports.ID) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('codename.agent-receipts:' || $1::uuid::text || '/' || $2::uuid::text, 0))`,
		postgresID(org), postgresID(agent))
	return databaseError("could not lock agent receipts", err)
}

func lockRenewalReplay(ctx context.Context, tx pgx.Tx, org, agent ports.ID) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('codename.renewal-replay:' || $1::uuid::text || '/' || $2::uuid::text, 0))`,
		postgresID(org), postgresID(agent))
	return databaseError("could not lock renewal replay", err)
}

func (tx *tenantTx) recheckRenewalReceipt(ctx context.Context) error {
	ref := tx.renewalReceipt
	if ref == nil {
		return nil
	}
	org := tx.session.Scope().Ref().OrganizationID
	if err := lockRenewalReplay(ctx, tx.raw, org, ref.AgentID); err != nil {
		return err
	}
	var allowed bool
	err := tx.raw.QueryRow(ctx, `
SELECT EXISTS (
  SELECT FROM agent_progress_checkpoints
  WHERE org_id=$1 AND agent_id=$2 AND renewal_replay_session=$3
    AND renewal_replay_for=active_session_id AND renewal_replay_until>clock_timestamp()
    AND $4 > renewal_replay_after AND $4 <= renewal_replay_through
    AND trust_generation=$5 AND enrollment_generation=$6
)`, postgresID(org), postgresID(ref.AgentID), postgresID(ref.SessionID), signedStepGeneration(ref.ReportSequence),
		signedStepGeneration(uint64(ref.TrustGeneration)), signedStepGeneration(uint64(ref.EnrollmentGeneration))).Scan(&allowed)
	if err != nil {
		return databaseError("could not recheck renewal receipt", err)
	}
	if !allowed {
		return errcode.AGENT003
	}
	return nil
}

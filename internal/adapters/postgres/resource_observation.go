package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

const resourceObservationAuthority = `
SELECT a.target_id, a.trust_generation::bigint, c.certificate_chain_der, a.public_key_fingerprint::bytea
FROM agents a
JOIN targets t ON (t.org_id, t.id) = (a.org_id, a.target_id)
JOIN organizations org ON org.id = a.org_id
JOIN installations install ON install.id = org.installation_id
JOIN agent_progress_checkpoints p ON (p.org_id, p.agent_id) = (a.org_id, a.id)
JOIN agent_certificates c ON (c.org_id, c.agent_id) = (a.org_id, a.id)
    AND (c.enrollment_generation, c.trust_generation) = (a.enrollment_generation, a.trust_generation)
JOIN resource_fences f ON (f.org_id, f.target_id) = (a.org_id, a.target_id)
WHERE a.org_id=$1 AND a.id=$2 AND f.resource_id=$3 AND f.resource_generation >= $4 AND p.active_session_id=$5
    AND (p.enrollment_generation, p.trust_generation) = (a.enrollment_generation, a.trust_generation)
    AND a.approved_at IS NOT NULL AND a.revoked_at IS NULL AND a.approved_roles @> ARRAY['cluster-connector']::agent_role[]
    AND t.runtime='kubernetes' AND c.activated_at IS NOT NULL AND c.revoked_at IS NULL
    AND c.issued_at <= statement_timestamp() AND c.expires_at > statement_timestamp()
    AND install.id=$6 AND install.trust_generation=a.trust_generation
    AND NOT (install.restore_locked OR install.upgrade_failed_locked)
ORDER BY c.issued_at DESC, c.serial DESC LIMIT 1`

// One row per reported resource keeps the latest signed report. A resource keeps the
// sequence it was first given, so a connector cannot grow the table beyond its fenced resources.
const saveResourceObservation = `
INSERT INTO resource_observations (org_id, target_id, agent_id, observation_seq, observed_at, trust_generation, observation,
    report_counter, report_content_digest, report_digest, report_signing_bytes, report_key_id, report_signature)
SELECT $1, $2, $3, coalesce(
        (SELECT observation_seq FROM resource_observations
         WHERE (org_id, target_id, agent_id) = ($1, $2, $3) AND observation->>'resource_id' = $4::uuid::text),
        (SELECT coalesce(max(observation_seq), 0) + 1 FROM resource_observations WHERE (org_id, target_id, agent_id) = ($1, $2, $3))),
    $5, $6, $7::jsonb || jsonb_build_object('resource_id', $4::uuid::text), $8, $9, $10, $11, $12, $13
ON CONFLICT (org_id, target_id, agent_id, observation_seq) DO UPDATE
SET observed_at=excluded.observed_at, trust_generation=excluded.trust_generation, observation=excluded.observation,
    report_counter=excluded.report_counter, report_content_digest=excluded.report_content_digest, report_digest=excluded.report_digest,
    report_signing_bytes=excluded.report_signing_bytes, report_key_id=excluded.report_key_id, report_signature=excluded.report_signature
WHERE resource_observations.observed_at < excluded.observed_at AND resource_observations.report_counter <= excluded.report_counter`

// RecordResourceObservation stores a connector report after the caller's signature check
// passes against the identity key this transaction reads. Reports without authority are dropped.
func (tx *tenantTx) RecordResourceObservation(ctx context.Context, report runtime.ResourceReport, signed runtime.SignedResourceReport,
	verify func([32]byte) bool) error {
	if tx.store.role != Worker || verify == nil || report.Counter == 0 || report.Counter > math.MaxInt64 ||
		report.Generation == 0 || report.Generation > math.MaxInt64 || len(signed.Signature) != 64 ||
		len(signed.SigningBytes) == 0 || len(signed.SigningBytes) > 262144 || signed.KeyID == "" {
		return errcode.AGENT003
	}
	if err := tx.queries.ShareTrustLock(ctx, postgresID(tx.store.installation)); err != nil {
		return databaseError("could not lock resource observation trust", err)
	}
	if err := lockAgentReceipts(ctx, tx.raw, tx.session.scope.Ref().OrganizationID, report.Agent); err != nil {
		return err
	}
	var target pgtype.UUID
	var trust int64
	var der, fingerprint []byte
	err := tx.raw.QueryRow(ctx, resourceObservationAuthority, tx.org(), postgresID(report.Agent), postgresID(report.Resource),
		signedStepGeneration(uint64(report.Generation)), postgresID(report.Session), postgresID(tx.store.installation)).
		Scan(&target, &trust, &der, &fingerprint)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return databaseError("could not verify resource observation authority", err)
	}
	public, key, err := certifiedIdentityKey(der, fingerprint)
	if err != nil || hex.EncodeToString(key[:]) != signed.KeyID || !verify(public) {
		return errcode.AGENT003
	}
	digest := sha256.Sum256(signed.SigningBytes)
	_, err = tx.raw.Exec(ctx, saveResourceObservation, tx.org(), target, postgresID(report.Agent), postgresID(report.Resource),
		timestamp(report.ObservedAt), trust, signed.Observation, signedStepGeneration(report.Counter), signed.ContentDigest[:],
		digest[:], signed.SigningBytes, signed.KeyID, signed.Signature)
	return databaseError("could not record resource observation", err)
}

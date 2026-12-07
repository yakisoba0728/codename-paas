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
SELECT a.target_id, a.trust_generation::bigint, c.certificate_chain_der, a.public_key_fingerprint::bytea, t.runtime::text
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
    AND a.approved_at IS NOT NULL AND a.revoked_at IS NULL
    AND (
        (NOT $7::boolean AND NOT $13::boolean AND t.runtime='kubernetes' AND a.approved_roles @> ARRAY['cluster-connector']::agent_role[])
        OR ($7 AND $11::uuid IS NULL AND NOT $13 AND t.runtime='kubernetes' AND a.approved_roles @> ARRAY['cluster-connector']::agent_role[]
            AND EXISTS (
            -- A Kubernetes route resource reports under the connector intent that issued its generation (R-KR6).
            SELECT FROM routes r
            JOIN step_signing_intents i ON (i.org_id,i.resource_id)=(r.org_id,r.id)
            JOIN operations o ON (o.org_id,o.id)=(i.org_id,i.operation_id)
            JOIN signed_envelopes signed ON (signed.org_id,signed.operation_id,signed.step_no,signed.sequence_no)
                =(i.org_id,i.operation_id,i.step_no,i.sequence_no)
            WHERE (r.org_id,r.id)=(a.org_id,$3) AND r.route_generation >= $4
              AND (i.operation_id,i.step_no)=($8,$9) AND o.scope_kind='environment'
              AND (o.project_id,o.environment_id,i.target_id,i.agent_id)=(r.project_id,r.environment_id,t.id,a.id)
              AND (i.enrollment_generation,i.trust_generation)=(a.enrollment_generation,a.trust_generation)
              AND i.authorized_action='ApplyRoute' AND i.role='cluster-connector' AND i.resource_generation=$4 AND i.work_digest=$10
        ))
        OR ($13 AND t.runtime='docker' AND a.approved_roles=ARRAY['workload']::agent_role[] AND p.docker_serving_capable AND EXISTS (
            SELECT FROM placements pl
            JOIN assignments slot ON (slot.org_id,slot.placement_id,slot.target_id)=(pl.org_id,pl.id,t.id)
            WHERE (pl.org_id,pl.service_id)=(a.org_id,f.resource_id) AND slot.retired_at IS NULL
        ))
        OR ($7 AND t.runtime='docker' AND a.approved_roles=ARRAY['edge']::agent_role[] AND EXISTS (
            SELECT FROM routes r
            JOIN placement_groups g ON (g.org_id,g.id)=(r.org_id,r.selected_group_id)
            WHERE (r.org_id,r.id)=(a.org_id,$3) AND g.runtime='docker'
              AND EXISTS (SELECT ` + dockerGroupEdgeTargets + ` AND edge_target.id=t.id)
              AND (
                ($11::uuid IS NOT NULL AND (r.selected_group_id,r.host::text) = ($11,$12) AND r.route_generation >= $4)
                OR ($11::uuid IS NULL AND r.route_generation >= $4 AND EXISTS (
                    SELECT FROM step_signing_intents i
                    JOIN operations o ON (o.org_id,o.id)=(i.org_id,i.operation_id)
                    JOIN signed_envelopes signed ON (signed.org_id,signed.operation_id,signed.step_no,signed.sequence_no)
                        =(i.org_id,i.operation_id,i.step_no,i.sequence_no)
                    WHERE (i.org_id,i.operation_id,i.step_no)=(r.org_id,$8,$9) AND o.scope_kind='environment'
                      AND (o.project_id,o.environment_id,i.target_id,i.agent_id,i.resource_id)=(r.project_id,r.environment_id,t.id,a.id,r.id)
                      AND (i.enrollment_generation,i.trust_generation)=(a.enrollment_generation,a.trust_generation)
                      AND i.authorized_action='ApplyRoute' AND i.role='edge' AND i.resource_generation=$4 AND i.work_digest=$10
                ))
              )
        ))
    )
    AND c.activated_at IS NOT NULL AND c.revoked_at IS NULL
    AND c.issued_at <= statement_timestamp() AND c.expires_at > statement_timestamp()
    AND install.id=$6 AND install.trust_generation=a.trust_generation
    AND NOT (install.restore_locked OR install.upgrade_failed_locked)
ORDER BY c.issued_at DESC, c.serial DESC LIMIT 1`

// One row per reported resource keeps the latest signed report. A resource keeps the
// sequence it was first given, so a node cannot grow the table beyond its authorized resources.
const saveResourceObservation = `
INSERT INTO resource_observations (org_id, target_id, agent_id, observation_seq, observed_at, trust_generation, observation,
    report_counter, report_content_digest, report_digest, report_signing_bytes, report_key_id, report_signature, report_session_id)
SELECT $1, $2, $3, coalesce(
        (SELECT observation_seq FROM resource_observations
         WHERE (org_id, target_id, agent_id) = ($1, $2, $3) AND observation->>'resource_id' = $4::uuid::text),
        (SELECT coalesce(max(observation_seq), 0) + 1 FROM resource_observations WHERE (org_id, target_id, agent_id) = ($1, $2, $3))),
    $5, $6, $7::jsonb || jsonb_build_object('resource_id', $4::uuid::text), $8, $9, $10, $11, $12, $13, $14
ON CONFLICT (org_id, target_id, agent_id, observation_seq) DO UPDATE
SET observed_at=excluded.observed_at, trust_generation=excluded.trust_generation, observation=excluded.observation,
    report_counter=excluded.report_counter, report_content_digest=excluded.report_content_digest, report_digest=excluded.report_digest,
    report_signing_bytes=excluded.report_signing_bytes, report_key_id=excluded.report_key_id, report_signature=excluded.report_signature, report_session_id=excluded.report_session_id
WHERE resource_observations.observed_at < excluded.observed_at AND (
    resource_observations.report_session_id IS DISTINCT FROM excluded.report_session_id
    OR resource_observations.report_counter <= excluded.report_counter)`

// RecordResourceObservation stores a node report after the caller's signature check
// passes against the identity key this transaction reads. Reports without authority are dropped.
func (tx *tenantTx) RecordResourceObservation(ctx context.Context, report runtime.ResourceReport, signed runtime.SignedResourceReport,
	verify func([32]byte) bool) error {
	if tx.store.role != Worker || verify == nil || report.Counter > math.MaxInt64 ||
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
	var applied runtime.AppliedResource
	if report.Route != nil {
		applied = *report.Route
	}
	var group pgtype.UUID
	var hostname string
	if transition := report.RouteTransition; transition != nil {
		group, hostname = postgresID(transition.Group), transition.Hostname
	}
	var target pgtype.UUID
	var trust int64
	var der, fingerprint []byte
	var targetRuntime string
	err := tx.raw.QueryRow(ctx, resourceObservationAuthority, tx.org(), postgresID(report.Agent), postgresID(report.Resource),
		signedStepGeneration(uint64(report.Generation)), postgresID(report.Session), postgresID(tx.store.installation),
		report.Route != nil || report.RouteTransition != nil, postgresID(applied.OperationID), signedStepNumber(uint32(applied.Step)),
		applied.WorkDigest[:], group, hostname, report.DockerServing).
		Scan(&target, &trust, &der, &fingerprint, &targetRuntime)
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
		digest[:], signed.SigningBytes, signed.KeyID, signed.Signature, postgresID(report.Session))
	if err != nil {
		return databaseError("could not record resource observation", err)
	}
	if targetRuntime == "kubernetes" && report.Route != nil && report.RouteReady || report.Certificate != nil {
		return tx.probeRoute(ctx, report)
	}
	return nil
}

// probeRoute records a node's passing route probe as the route's last probe,
// with the expiry of the leaf the probe verified for the route host (D-014,
// 2026-12-08). Only a newer probe of the confirmed current generation advances
// it, so a probe of a superseded or pending generation never reads as current.
// A leaf for another name or a route the product does not terminate (tunnel)
// leaves the expiry unchanged.
func (tx *tenantTx) probeRoute(ctx context.Context, report runtime.ResourceReport) error {
	var expires pgtype.Timestamptz
	var name string
	if served := report.Certificate; served != nil {
		expires, name = timestamp(served.NotAfter), string(served.ServerName)
	}
	_, err := tx.raw.Exec(ctx, `UPDATE routes SET last_probe_at=$4,
		    certificate_expires_at=CASE WHEN $5::timestamptz IS NOT NULL AND host::text=$6::text AND exposure_mode='edge'
		        THEN $5::timestamptz ELSE certificate_expires_at END
		WHERE org_id=$1 AND id=$2 AND route_generation=$3 AND observed_generation=route_generation
		  AND pending_operation_id IS NULL AND (last_probe_at IS NULL OR last_probe_at < $4)`,
		tx.org(), postgresID(report.Resource), signedStepGeneration(uint64(report.Generation)), timestamp(report.ObservedAt),
		expires, name)
	return databaseError("could not record route probe", err)
}

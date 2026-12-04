package postgres

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/domain/recovery"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type AgentScope struct {
	Installation, Org, Agent ports.ID
}

type AgentTx struct {
	tx    pgx.Tx
	scope AgentScope
}

type AgentIdentityRow struct {
	Target                    ports.ID
	RoleNames                 []string
	Certificate               []byte
	PublicKey                 [32]byte
	KeyFingerprint, SealID    work.Digest
	Trust, Enrollment, Policy uint64
	Serial                    []byte
	IssuedAt, ExpiresAt       time.Time
}

type AgentCheckpointRow struct {
	Instance, Session ports.ID
	Counter           uint64
	Digest            work.Digest
	ReplaySession     ports.ID
	ReplayUntil       time.Time
	ReplayThrough     uint64
	ReplayAfter       uint64
}

type WorkSigningKeyRow struct {
	ID                 string
	Public             [32]byte
	NotBefore, Expires time.Time
}

type ReceiptWatermarkRow struct {
	Resource   ports.ID
	Generation uint64
}

func (store *Store) InAgentTx(ctx context.Context, scope AgentScope, exclusiveTrust bool, run func(*AgentTx) error) error {
	return store.inAgentTx(ctx, scope, exclusiveTrust, false, run)
}

func (store *Store) InRenewalReplayTx(ctx context.Context, scope AgentScope, run func(*AgentTx) error) error {
	return store.inAgentTx(ctx, scope, true, true, run)
}

func (store *Store) inAgentTx(ctx context.Context, scope AgentScope, exclusiveTrust, renewalReplay bool, run func(*AgentTx) error) error {
	if store.role != Signer || scope.Installation == (ports.ID{}) || scope.Org == (ports.ID{}) || scope.Agent == (ports.ID{}) {
		return ErrTenantScope
	}
	return store.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		q := sqlgen.New(tx)
		if err := q.BindWorkerScope(ctx, sqlgen.BindWorkerScopeParams{OrgID: postgresID(scope.Org), InstallationID: postgresID(scope.Installation)}); err != nil {
			return databaseError("could not bind signer scope", err)
		}
		if renewalReplay {
			if err := lockRenewalReplayAdmission(ctx, tx, scope); err != nil {
				return err
			}
		}
		if exclusiveTrust {
			_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('codename.trust:' || $1::uuid::text, 0))`, postgresID(scope.Installation))
			if err != nil {
				return databaseError("could not lock installation trust", err)
			}
		} else if err := q.ShareTrustLock(ctx, postgresID(scope.Installation)); err != nil {
			return databaseError("could not lock agent trust", err)
		}
		if err := lockNodeRevocation(ctx, tx, scope.Org, false); err != nil {
			return err
		}
		if err := lockAgentReceipts(ctx, tx, scope.Org, scope.Agent); err != nil {
			return err
		}
		return run(&AgentTx{tx: tx, scope: scope})
	})
}

// PreviewRenewal runs the complete signer checks and always rolls back the
// candidate changes before its prepared lease is returned.
func (tx *AgentTx) PreviewRenewal(ctx context.Context, run func(*AgentTx) error) error {
	savepoint, err := tx.tx.Begin(ctx)
	if err != nil {
		return databaseError("could not begin renewal preview", err)
	}
	scoped := &AgentTx{tx: savepoint, scope: tx.scope}
	err = run(scoped)
	return errors.Join(err, databaseError("could not roll back renewal preview", savepoint.Rollback(ctx)))
}

// ClearRenewalReplay revokes a disconnected candidate without waiting for the
// agent receipt lock held by a worker processing its last frame.
func (store *Store) ClearRenewalReplay(ctx context.Context, scope AgentScope, session work.ID) error {
	if store.role != Signer || scope.Installation == (work.ID{}) || scope.Org == (work.ID{}) ||
		scope.Agent == (work.ID{}) || session == (work.ID{}) {
		return ErrTenantScope
	}
	return store.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := sqlgen.New(tx).BindWorkerScope(ctx, sqlgen.BindWorkerScopeParams{
			OrgID: postgresID(scope.Org), InstallationID: postgresID(scope.Installation),
		}); err != nil {
			return databaseError("could not bind renewal replay cleanup", err)
		}
		if err := lockRenewalReplayAdmission(ctx, tx, scope); err != nil {
			return err
		}
		if err := lockRenewalReplay(ctx, tx, scope.Org, scope.Agent); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
UPDATE agent_progress_checkpoints
SET renewal_replay_session=NULL, renewal_replay_for=NULL, renewal_replay_until=NULL,
    renewal_replay_through=NULL, renewal_replay_after=NULL
WHERE org_id=$1 AND agent_id=$2 AND renewal_replay_session=$3`,
			postgresID(scope.Org), postgresID(scope.Agent), postgresID(session))
		return databaseError("could not clear renewal replay", err)
	})
}

// Keep admission and cleanup ordered even while admission waits for trust.
func lockRenewalReplayAdmission(ctx context.Context, tx pgx.Tx, scope AgentScope) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('codename.renewal-replay-admission:' || $1::uuid::text || '/' || $2::uuid::text, 0))`,
		postgresID(scope.Org), postgresID(scope.Agent))
	return databaseError("could not lock renewal replay admission", err)
}

const liveAgentIdentity = `
SELECT a.target_id, a.approved_roles::text[], c.certificate_chain_der, a.public_key_fingerprint::bytea,
       a.trust_generation::bigint, a.enrollment_generation::bigint, o.policy_generation::bigint,
       c.serial, c.issued_at, c.expires_at, seal.key_id::bytea
FROM agents AS a
JOIN organizations AS o ON o.id = a.org_id AND o.installation_id = $3
JOIN installations AS i ON i.id = $3
JOIN LATERAL (
    SELECT cert.serial, cert.certificate_chain_der, cert.issued_at, cert.expires_at, cert.revoked_at
    FROM agent_certificates AS cert
    WHERE (cert.org_id,cert.agent_id,cert.trust_generation,cert.enrollment_generation)
        = (a.org_id,a.id,a.trust_generation,a.enrollment_generation)
      AND cert.activated_at IS NOT NULL
    ORDER BY cert.activated_at DESC, cert.issued_at DESC, cert.serial DESC
    LIMIT 1
) AS c ON true
JOIN agent_sealing_keys AS seal ON (seal.org_id, seal.agent_id, seal.enrollment_generation) = (a.org_id, a.id, a.enrollment_generation)
  AND seal.revoked_at IS NULL AND seal.retired_at IS NULL
JOIN targets AS t ON (t.org_id, t.id) = (a.org_id, a.target_id)
LEFT JOIN servers AS s ON (s.org_id, s.id) = (t.org_id, t.server_id)
LEFT JOIN clusters AS cluster ON (cluster.org_id,cluster.id)=(t.org_id,t.cluster_id)
WHERE a.org_id = $1 AND a.id = $2 AND a.approved_at IS NOT NULL AND a.revoked_at IS NULL
  AND a.trust_generation = i.trust_generation
  AND (NOT $4::boolean OR NOT (i.issuance_locked OR i.restore_locked OR i.upgrade_failed_locked))
  AND ($5::boolean OR NOT EXISTS (
    SELECT FROM agent_identity_quarantines AS q
    WHERE (q.org_id,q.agent_id,q.enrollment_generation,q.trust_generation) =
          (a.org_id,a.id,a.enrollment_generation,a.trust_generation)
      AND q.released_at IS NULL
  ))
  AND ((t.runtime = 'docker' AND s.id IS NOT NULL AND s.decommissioned_at IS NULL)
    OR (t.runtime = 'kubernetes' AND cluster.id IS NOT NULL AND cluster.decommissioned_at IS NULL
        AND a.approved_roles = ARRAY['cluster-connector']::agent_role[]))
  AND c.revoked_at IS NULL AND c.issued_at <= statement_timestamp()`

func (tx *AgentTx) Identity(ctx context.Context) (AgentIdentityRow, error) {
	return tx.identity(ctx, true, false)
}

func (tx *AgentTx) ReportingIdentity(ctx context.Context) (AgentIdentityRow, error) {
	return tx.identity(ctx, false, false)
}

// ReturningIdentity also reads a quarantined identity so that an expired node can record its return
// request. Issuance still requires the approval that released the quarantine (agent_replacement.go).
func (tx *AgentTx) ReturningIdentity(ctx context.Context) (AgentIdentityRow, error) {
	return tx.identity(ctx, true, true)
}

func (tx *AgentTx) identity(ctx context.Context, issue, quarantined bool) (AgentIdentityRow, error) {
	var result AgentIdentityRow
	var target pgtype.UUID
	var trust, enrollment, policy int64
	var fingerprint, seal []byte
	err := tx.tx.QueryRow(ctx, liveAgentIdentity, postgresID(tx.scope.Org), postgresID(tx.scope.Agent), postgresID(tx.scope.Installation),
		issue, quarantined).
		Scan(&target, &result.RoleNames, &result.Certificate, &fingerprint, &trust, &enrollment, &policy, &result.Serial, &result.IssuedAt, &result.ExpiresAt, &seal)
	if err != nil {
		return result, rowError("could not read agent identity", err)
	}
	if len(seal) != len(result.SealID) {
		return result, errcode.AGENT003
	}
	result.SealID = work.Digest(seal)
	result.Target, result.Trust, result.Enrollment, result.Policy = target.Bytes, unsignedCounter(trust), unsignedCounter(enrollment), unsignedCounter(policy)
	result.PublicKey, result.KeyFingerprint, err = certifiedIdentityKey(result.Certificate, fingerprint)
	return result, err
}

func (tx *AgentTx) SigningKey(ctx context.Context, id string, generation uint64) (WorkSigningKeyRow, error) {
	var result WorkSigningKeyRow
	var public []byte
	err := tx.tx.QueryRow(ctx, `
SELECT public_key, not_before, expires_at FROM trust_keys
WHERE installation_id = $1 AND key_id = $2 AND trust_generation = $3 AND purpose = 'work-signing'
  AND revoked_at IS NULL AND not_before <= statement_timestamp() AND expires_at > statement_timestamp()`,
		postgresID(tx.scope.Installation), id, signedStepGeneration(generation)).Scan(&public, &result.NotBefore, &result.Expires)
	if err != nil {
		return result, rowError("could not read active signing key", err)
	}
	if len(public) != len(result.Public) {
		return result, ErrNotFound
	}
	result.ID, result.Public = id, [32]byte(public)
	return result, nil
}

func (tx *AgentTx) Checkpoint(ctx context.Context, identity AgentIdentityRow) (AgentCheckpointRow, error) {
	var result AgentCheckpointRow
	var instance, session, replay pgtype.UUID
	var replayUntil pgtype.Timestamptz
	var replayThrough, replayAfter pgtype.Int8
	var digest []byte
	var counter int64
	err := tx.tx.QueryRow(ctx, `
SELECT journal_instance, active_session_id, counter::bigint, journal_digest::bytea,
       CASE WHEN renewal_replay_for = active_session_id THEN renewal_replay_session END,
       renewal_replay_until, renewal_replay_through, renewal_replay_after
FROM agent_progress_checkpoints WHERE org_id = $1 AND agent_id = $2 AND trust_generation = $3 AND enrollment_generation = $4`,
		postgresID(tx.scope.Org), postgresID(tx.scope.Agent), signedStepGeneration(identity.Trust), signedStepGeneration(identity.Enrollment)).
		Scan(&instance, &session, &counter, &digest, &replay, &replayUntil, &replayThrough, &replayAfter)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, nil
	}
	if err != nil {
		return result, databaseError("could not read agent checkpoint", err)
	}
	if len(digest) != len(result.Digest) {
		return result, errcode.AGENT003
	}
	result.Instance, result.Session, result.Counter, result.Digest = instance.Bytes, session.Bytes, unsignedCounter(counter), work.Digest(digest)
	result.ReplaySession, result.ReplayUntil, result.ReplayThrough = replay.Bytes, replayUntil.Time, unsignedCounter(replayThrough.Int64)
	result.ReplayAfter = unsignedCounter(replayAfter.Int64)
	return result, nil
}

func (tx *AgentTx) AdmitRenewalReplay(ctx context.Context, session work.ID, until time.Time, after, through uint64) error {
	tag, err := tx.tx.Exec(ctx, `
UPDATE agent_progress_checkpoints
SET renewal_replay_session=$3, renewal_replay_for=active_session_id, renewal_replay_until=$4, renewal_replay_through=$5, renewal_replay_after=$6
WHERE org_id=$1 AND agent_id=$2 AND active_session_id IS NOT NULL`,
		postgresID(tx.scope.Org), postgresID(tx.scope.Agent), postgresID(session), until, signedStepGeneration(through), signedStepGeneration(after))
	if err != nil {
		return databaseError("could not admit renewal replay", err)
	}
	if tag.RowsAffected() != 1 {
		return errcode.AGENT003
	}
	return nil
}

func (tx *AgentTx) SaveCheckpoint(ctx context.Context, identity AgentIdentityRow, checkpoint AgentCheckpointRow) error {
	_, err := tx.tx.Exec(ctx, `
INSERT INTO agent_progress_checkpoints (org_id, agent_id, enrollment_generation, trust_generation,
  journal_instance, counter, journal_digest, active_session_id, observed_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,statement_timestamp())
ON CONFLICT (org_id, agent_id) DO UPDATE SET
  enrollment_generation = excluded.enrollment_generation, trust_generation = excluded.trust_generation,
  journal_instance = excluded.journal_instance, counter = excluded.counter, journal_digest = excluded.journal_digest,
  journal_proven_counter = CASE WHEN (agent_progress_checkpoints.trust_generation,
      agent_progress_checkpoints.enrollment_generation, agent_progress_checkpoints.journal_instance) =
      (excluded.trust_generation, excluded.enrollment_generation, excluded.journal_instance)
      THEN agent_progress_checkpoints.journal_proven_counter END,
  journal_proven_at = CASE WHEN (agent_progress_checkpoints.trust_generation,
      agent_progress_checkpoints.enrollment_generation, agent_progress_checkpoints.journal_instance) =
      (excluded.trust_generation, excluded.enrollment_generation, excluded.journal_instance)
      THEN agent_progress_checkpoints.journal_proven_at END,
  active_session_id = excluded.active_session_id, observed_at = excluded.observed_at,
  session_live_until = CASE WHEN agent_progress_checkpoints.active_session_id=excluded.active_session_id
      THEN agent_progress_checkpoints.session_live_until END,
  session_remote_address = CASE WHEN agent_progress_checkpoints.active_session_id=excluded.active_session_id
      THEN agent_progress_checkpoints.session_remote_address END,
  session_heartbeat_at = CASE WHEN agent_progress_checkpoints.active_session_id=excluded.active_session_id
      THEN agent_progress_checkpoints.session_heartbeat_at END,
  session_lease_acknowledged = agent_progress_checkpoints.session_lease_acknowledged
      AND agent_progress_checkpoints.active_session_id IS NOT DISTINCT FROM excluded.active_session_id,
  renewal_replay_session = CASE WHEN agent_progress_checkpoints.active_session_id=excluded.active_session_id
      THEN agent_progress_checkpoints.renewal_replay_session END,
  renewal_replay_for = CASE WHEN agent_progress_checkpoints.active_session_id=excluded.active_session_id
      THEN agent_progress_checkpoints.renewal_replay_for END,
  renewal_replay_until = CASE WHEN agent_progress_checkpoints.active_session_id=excluded.active_session_id
      THEN agent_progress_checkpoints.renewal_replay_until END,
  renewal_replay_through = CASE WHEN agent_progress_checkpoints.active_session_id=excluded.active_session_id
      THEN agent_progress_checkpoints.renewal_replay_through END,
  renewal_replay_after = CASE WHEN agent_progress_checkpoints.active_session_id=excluded.active_session_id
      THEN agent_progress_checkpoints.renewal_replay_after END,
  observation_heartbeat_sequence = CASE WHEN agent_progress_checkpoints.active_session_id=excluded.active_session_id
      THEN agent_progress_checkpoints.observation_heartbeat_sequence ELSE 0 END,
  edge_route_binding_capable = agent_progress_checkpoints.edge_route_binding_capable
      AND agent_progress_checkpoints.active_session_id=excluded.active_session_id,
  docker_serving_capable = agent_progress_checkpoints.docker_serving_capable
      AND agent_progress_checkpoints.active_session_id=excluded.active_session_id,
  docker_workload_capable = agent_progress_checkpoints.docker_workload_capable
      AND agent_progress_checkpoints.active_session_id IS NOT DISTINCT FROM excluded.active_session_id,
  restart_capable = agent_progress_checkpoints.restart_capable
      AND agent_progress_checkpoints.active_session_id IS NOT DISTINCT FROM excluded.active_session_id,
  observation_lease_until = CASE WHEN agent_progress_checkpoints.active_session_id=excluded.active_session_id
      THEN agent_progress_checkpoints.observation_lease_until END,
  docker_workload_lease_until = CASE WHEN agent_progress_checkpoints.active_session_id=excluded.active_session_id
      THEN agent_progress_checkpoints.docker_workload_lease_until END,
  cluster_binding_capability = CASE WHEN agent_progress_checkpoints.active_session_id=excluded.active_session_id
      THEN agent_progress_checkpoints.cluster_binding_capability END,
  cluster_verified_at = CASE WHEN agent_progress_checkpoints.active_session_id=excluded.active_session_id
      THEN agent_progress_checkpoints.cluster_verified_at END,
  cluster_verification_sequence = CASE WHEN agent_progress_checkpoints.active_session_id=excluded.active_session_id
      THEN agent_progress_checkpoints.cluster_verification_sequence ELSE 0 END`,
		postgresID(tx.scope.Org), postgresID(tx.scope.Agent), signedStepGeneration(identity.Enrollment), signedStepGeneration(identity.Trust),
		postgresID(checkpoint.Instance), signedStepGeneration(checkpoint.Counter), checkpoint.Digest[:], postgresID(checkpoint.Session))
	return databaseError("could not save agent checkpoint", err)
}

// RecordJournalProof is called by the signer inside the verified heartbeat transaction.
func (tx *AgentTx) RecordJournalProof(ctx context.Context, session work.ID, trust, enrollment, counter uint64) error {
	rows, err := tx.tx.Exec(ctx, `
UPDATE agent_progress_checkpoints
SET journal_proven_counter=counter, journal_proven_at=statement_timestamp()
WHERE (org_id,agent_id,active_session_id,trust_generation,enrollment_generation,counter)=($1,$2,$3,$4,$5,$6)`,
		postgresID(tx.scope.Org), postgresID(tx.scope.Agent), postgresID(session),
		signedStepGeneration(trust), signedStepGeneration(enrollment), signedStepGeneration(counter))
	if err != nil {
		return databaseError("could not record verified agent journal", err)
	}
	if rows.RowsAffected() != 1 {
		return errcode.AGENT003
	}
	return nil
}

func (tx *AgentTx) ConfirmWorkloadCapabilities(ctx context.Context, session work.ID, docker, restart, serving bool) error {
	_, err := tx.tx.Exec(ctx, `
UPDATE agent_progress_checkpoints SET docker_workload_capable=$4, restart_capable=$5, docker_serving_capable=$6
WHERE org_id=$1 AND agent_id=$2 AND active_session_id=$3`,
		postgresID(tx.scope.Org), postgresID(tx.scope.Agent), postgresID(session), docker, restart, serving)
	return databaseError("could not confirm workload capabilities", err)
}

// RecordWorkloadLease shares the lease column with older Docker-only binaries.
func (tx *AgentTx) RecordWorkloadLease(ctx context.Context, session work.ID, expires time.Time) error {
	_, err := tx.tx.Exec(ctx, `
UPDATE agent_progress_checkpoints SET docker_workload_lease_until=$4
WHERE org_id=$1 AND agent_id=$2 AND active_session_id=$3 AND (docker_workload_capable OR restart_capable)`,
		postgresID(tx.scope.Org), postgresID(tx.scope.Agent), postgresID(session), timestamp(expires))
	return databaseError("could not record workload lease", err)
}

func (tx *AgentTx) HoldInstallation(ctx context.Context, digest work.Digest) error {
	evidence := recovery.Regression{Installation: tx.scope.Installation, Source: recovery.AgentHello, EvidenceDigest: digest}
	if !evidence.Valid() {
		return recovery.ErrHistory
	}
	tag, err := tx.tx.Exec(ctx, `
UPDATE installations SET issuance_locked = true, issuance_lock_reason = 'cp-history-regressed'
WHERE id = $1 AND NOT issuance_locked`, postgresID(tx.scope.Installation))
	if err == nil && tag.RowsAffected() != 1 {
		return ErrNotFound
	}
	if err != nil {
		return databaseError("could not hold regressed installation", err)
	}
	return auditHistoryRegression(ctx, sqlgen.New(tx.tx), evidence)
}

type CommittedNodeReceipt struct {
	SigningBytes, Signature                         []byte
	ContentDigest, WorkDigest                       work.Digest
	Resource, Operation                             ports.ID
	Generation, Sequence, LeaseFence, ResourceFence uint64
	Step, Attempt                                   uint32
	Phase                                           string
}

func (tx *AgentTx) CommittedReceipt(ctx context.Context, identity AgentIdentityRow, sequence uint64) (CommittedNodeReceipt, error) {
	var result CommittedNodeReceipt
	var resource, operation pgtype.UUID
	var digest, workDigest []byte
	var generation, sequenceNo, leaseFence, resourceFence int64
	var step, attempt int32
	rows, err := tx.tx.Query(ctx, `
SELECT r.report_signing_bytes, r.report_signature, r.report_content_digest::bytea, i.resource_id, i.resource_generation::bigint,
       i.operation_id, i.step_no, i.sequence_no::bigint, i.attempt, i.lease_fence::bigint,
       i.resource_fence::bigint, i.work_digest::bytea, r.phase
FROM work_receipts AS r JOIN step_signing_intents AS i USING (org_id, operation_id, step_no, sequence_no)
WHERE r.org_id = $1 AND i.agent_id = $2 AND i.trust_generation = $3 AND i.enrollment_generation = $4 AND r.report_counter = $5
LIMIT 2`,
		postgresID(tx.scope.Org), postgresID(tx.scope.Agent), signedStepGeneration(identity.Trust), signedStepGeneration(identity.Enrollment), signedStepGeneration(sequence))
	if err != nil {
		return result, databaseError("could not read committed report", err)
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return result, databaseError("could not read committed report", err)
		}
		return result, ErrNotFound
	}
	if err := rows.Scan(&result.SigningBytes, &result.Signature, &digest, &resource, &generation, &operation, &step,
		&sequenceNo, &attempt, &leaseFence, &resourceFence, &workDigest, &result.Phase); err != nil {
		return result, databaseError("could not read committed report", err)
	}
	if rows.Next() || len(digest) != len(result.ContentDigest) || len(workDigest) != len(result.WorkDigest) {
		return result, errcode.AGENT003
	}
	if err := rows.Err(); err != nil {
		return result, databaseError("could not read committed report", err)
	}
	result.ContentDigest, result.WorkDigest = work.Digest(digest), work.Digest(workDigest)
	result.Resource, result.Operation = resource.Bytes, operation.Bytes
	result.Generation, result.Sequence, result.LeaseFence, result.ResourceFence = unsignedCounter(generation), unsignedCounter(sequenceNo), unsignedCounter(leaseFence), unsignedCounter(resourceFence)
	result.Step, result.Attempt = unsignedStepNumber(step), unsignedStepNumber(attempt)
	return result, nil
}

func (tx *AgentTx) Watermarks(ctx context.Context) ([]ReceiptWatermarkRow, error) {
	rows, err := tx.tx.Query(ctx, `
SELECT resource_id, max_generation::bigint FROM agent_receipt_watermarks
WHERE org_id = $1 AND agent_id = $2 ORDER BY resource_id`, postgresID(tx.scope.Org), postgresID(tx.scope.Agent))
	if err != nil {
		return nil, databaseError("could not read receipt watermarks", err)
	}
	defer rows.Close()
	var result []ReceiptWatermarkRow
	for rows.Next() {
		var resource pgtype.UUID
		var generation int64
		if err := rows.Scan(&resource, &generation); err != nil {
			return nil, databaseError("could not read receipt watermark", err)
		}
		result = append(result, ReceiptWatermarkRow{Resource: resource.Bytes, Generation: unsignedCounter(generation)})
	}
	return result, databaseError("could not read receipt watermarks", rows.Err())
}

func (tx *AgentTx) SaveWatermark(ctx context.Context, resource ports.ID, generation, sequence uint64) error {
	_, err := tx.tx.Exec(ctx, `
INSERT INTO agent_receipt_watermarks (org_id, agent_id, resource_id, max_generation, receipt_sequence)
VALUES ($1,$2,$3,$4,$5)
ON CONFLICT (org_id, agent_id, resource_id) DO UPDATE
SET max_generation = greatest(agent_receipt_watermarks.max_generation, excluded.max_generation),
    receipt_sequence = greatest(agent_receipt_watermarks.receipt_sequence, excluded.receipt_sequence)`,
		postgresID(tx.scope.Org), postgresID(tx.scope.Agent), postgresID(resource), signedStepGeneration(generation), signedStepGeneration(sequence))
	return databaseError("could not save receipt watermark", err)
}

func (tx *AgentTx) PendingWork(ctx context.Context, identity AgentIdentityRow) (*SigningStepTx, error) {
	if slices.Equal(identity.RoleNames, []string{"builder"}) {
		receipt, intent, err := tx.PendingBuilderWork(ctx, identity)
		if err != nil {
			return nil, err
		}
		return &SigningStepTx{tx: tx.tx, installation: tx.scope.Installation,
			key: ports.StepKey{OrganizationID: tx.scope.Org, OperationID: ports.OperationID(receipt.Operation),
				Step: work.StepNumber(receipt.Step), TrustGeneration: work.Generation(identity.Trust)},
			builder: &PendingBuildEvidence{Receipt: receipt, Intent: intent}}, nil
	}
	var operation pgtype.UUID
	var step int32
	err := tx.tx.QueryRow(ctx, `
SELECT intent.operation_id, intent.step_no
FROM step_signing_intents AS intent
JOIN signed_envelopes AS signed USING (org_id, operation_id, step_no, sequence_no)
JOIN operation_steps AS s ON (s.org_id, s.operation_id, s.step_no) = (intent.org_id, intent.operation_id, intent.step_no)
WHERE intent.org_id = $1 AND intent.agent_id = $2 AND intent.target_id = $3
  AND intent.trust_generation = $4 AND intent.enrollment_generation = $5
  AND intent.role::text = ANY($6::text[])
  AND (intent.role IN ('workload', 'cluster-connector') OR (intent.role='edge' AND EXISTS (
      SELECT FROM approved_docker_route_shifts approved
      WHERE (approved.org_id,approved.operation_id,approved.route_id,approved.route_generation)
          =(intent.org_id,intent.operation_id,intent.resource_id,intent.resource_generation)
  )))
  AND s.completed_at IS NULL AND s.attempt = intent.attempt AND s.lease_fence = intent.lease_fence
  AND s.lease_expires_at > statement_timestamp() AND intent.expires_at > statement_timestamp()
  AND NOT EXISTS (
    SELECT FROM work_receipts AS r
    WHERE (r.org_id, r.operation_id, r.step_no, r.sequence_no) =
      (signed.org_id, signed.operation_id, signed.step_no, signed.sequence_no)
  )
ORDER BY signed.signed_at, intent.operation_id, intent.step_no LIMIT 1`, postgresID(tx.scope.Org), postgresID(tx.scope.Agent),
		postgresID(identity.Target), signedStepGeneration(identity.Trust), signedStepGeneration(identity.Enrollment), identity.RoleNames).Scan(&operation, &step)
	if err != nil {
		return nil, rowError("could not read pending work", err)
	}
	return &SigningStepTx{tx: tx.tx, installation: tx.scope.Installation, key: ports.StepKey{
		OrganizationID: tx.scope.Org, OperationID: operation.Bytes, Step: work.StepNumber(unsignedStepNumber(step)), TrustGeneration: work.Generation(identity.Trust),
	}}, nil
}

// HeldRetryAgentSession checks that a signer-observed hello is still associated
// with this enrolled identity. A disconnected agent can retain its session ID.
func (s *Store) HeldRetryAgentSession(ctx context.Context, request ports.HeldRetryAgentRequest) (work.ID, error) {
	var session work.ID
	ref := request.Scope
	err := s.InAgentTx(ctx, AgentScope{Installation: ref.InstallationID, Org: ref.OrganizationID, Agent: request.Agent}, false, func(tx *AgentTx) error {
		row, err := tx.Identity(ctx)
		if err != nil {
			return err
		}
		if row.Target != request.Target || row.Trust != uint64(request.Trust) || row.Enrollment != uint64(request.Enrollment) {
			return errcode.AGENT002
		}
		checkpoint, err := tx.Checkpoint(ctx, row)
		session = checkpoint.Session
		return err
	})
	return session, err
}

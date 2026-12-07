package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/domain/releases"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

const rolloutWorkloadAuthority = `
SELECT i.target_id, ` + approvedRolloutApplication + `, o.project_id, o.environment_id, c.certificate_chain_der, a.public_key_fingerprint::bytea
FROM step_signing_intents i
JOIN signed_envelopes signed USING (org_id,operation_id,step_no,sequence_no)
JOIN operations o ON (o.org_id, o.id) = (i.org_id, i.operation_id)` + approvedRolloutReleaseJoin + `
JOIN organizations org ON org.id = o.org_id
JOIN installations install ON install.id = org.installation_id
JOIN work_receipts r ON (r.org_id, r.operation_id, r.step_no, r.sequence_no) = (i.org_id, i.operation_id, i.step_no, i.sequence_no)
JOIN agents a ON (a.org_id, a.id, a.target_id) = (i.org_id, i.agent_id, i.target_id)
JOIN targets t ON (t.org_id, t.id) = (i.org_id, i.target_id)
JOIN agent_progress_checkpoints p ON (p.org_id, p.agent_id) = (i.org_id, i.agent_id)
JOIN agent_certificates c ON (c.org_id, c.agent_id) = (i.org_id, i.agent_id)
    AND c.enrollment_generation = i.enrollment_generation AND c.trust_generation = i.trust_generation
LEFT JOIN resource_fences f ON (f.org_id, f.target_id, f.resource_id) = (i.org_id, i.target_id, i.resource_id)
WHERE i.org_id=$1 AND i.operation_id=$2 AND i.step_no=$3 AND i.agent_id=$4 AND i.resource_id=$5
    AND i.resource_generation=$6 AND i.work_digest=$7 AND i.authorized_action='EnsureRevision'
    AND (($11::boolean AND t.runtime='kubernetes' AND i.role='cluster-connector')
         OR (NOT $11::boolean AND t.runtime='docker' AND i.role='workload'
             AND ((f.resource_generation,f.fence_token,f.work_digest)=(i.resource_generation,i.resource_fence,i.work_digest)
                  OR EXISTS (
                      SELECT FROM step_signing_intents drain
                      WHERE (drain.org_id,drain.operation_id,drain.agent_id,drain.target_id,drain.resource_id,
                             drain.trust_generation,drain.enrollment_generation)=
                            (i.org_id,i.operation_id,i.agent_id,i.target_id,i.resource_id,i.trust_generation,i.enrollment_generation)
                        AND drain.authorized_action='RetireRevision' AND drain.role='workload'
                        AND drain.resource_fence-1=i.resource_fence AND drain.resource_generation=i.resource_generation
                        AND (f.resource_generation,f.fence_token,f.work_digest)=
                            (drain.resource_generation,drain.resource_fence,drain.work_digest)
                  ))))
    AND r.phase='Completed' AND r.result_code IS NULL AND r.report_counter <= $8
    AND p.active_session_id=$9 AND p.counter >= $8
    AND (p.enrollment_generation,p.trust_generation) = (i.enrollment_generation,i.trust_generation)
    AND (a.enrollment_generation,a.trust_generation) = (i.enrollment_generation,i.trust_generation)
    AND a.approved_at IS NOT NULL AND a.revoked_at IS NULL AND i.role=ANY(a.approved_roles)
    AND o.action IN ('planAppDeploy', 'planAppRestart', 'planReleaseRollback','planResolveHeldOperation') AND o.scope_kind='environment'
    AND o.finished_at IS NULL AND o.cancel_requested_at IS NULL
    AND (o.phase IN ('Prepare','Verify','Shift','Drain') OR (o.phase='Held' AND o.reason='risk-escalated'))
    AND c.activated_at IS NOT NULL AND c.revoked_at IS NULL AND c.issued_at <= statement_timestamp()
    AND c.expires_at > statement_timestamp() AND install.id=$10 AND install.trust_generation=i.trust_generation
    AND NOT (install.issuance_locked OR install.restore_locked OR install.upgrade_failed_locked)
ORDER BY c.issued_at DESC, c.serial DESC LIMIT 1`

// RecordRolloutWorkloadEvidence keeps each verified ready report with the bytes its node signed.
func (tx *tenantTx) RecordRolloutWorkloadEvidence(ctx context.Context, proof runtime.WorkloadEvidence, keyID string,
	signature []byte, verify func([32]byte) ([]byte, error)) error {
	if tx.store.role != Worker || verify == nil || proof.Counter > math.MaxInt64 || proof.Sequence > math.MaxInt64 ||
		proof.Step > math.MaxInt32 || proof.Generation > math.MaxInt64 || proof.RestartOrdinal > math.MaxInt64 {
		return errcode.AGENT003
	}
	if err := tx.queries.ShareTrustLock(ctx, postgresID(tx.store.installation)); err != nil {
		return databaseError("could not lock workload observation trust", err)
	}
	scope := tx.session.scope.Ref()
	authority, err := tx.workloadEvidenceAuthority(ctx, scope, proof, keyID, verify)
	if err != nil || len(authority.signed) == 0 {
		return err
	}
	state, err := tx.readRollout(ctx, authority.position)
	if err != nil || !matchesRolloutWorkloadEvidence(state.Run, proof, authority.target) {
		return err
	}
	return tx.writeRolloutWorkloadEvidence(ctx, proof, authority, signature)
}

type workloadEvidenceAuthority struct {
	target   work.ID
	signed   []byte
	position sqlgen.ReadRolloutCheckpointParams
}

func (tx *tenantTx) workloadEvidenceAuthority(ctx context.Context, ref model.ScopeRef, proof runtime.WorkloadEvidence, keyID string,
	verify func([32]byte) ([]byte, error)) (workloadEvidenceAuthority, error) {
	var target, app, project, environment pgtype.UUID
	var der, fingerprint []byte
	err := tx.raw.QueryRow(ctx, rolloutWorkloadAuthority, tx.org(), postgresID(proof.Operation), signedStepNumber(uint32(proof.Step)),
		postgresID(proof.Agent), postgresID(proof.Resource), signedStepGeneration(uint64(proof.Generation)),
		proof.WorkDigest[:], signedStepGeneration(proof.Counter), postgresID(proof.Session), postgresID(tx.store.installation), proof.Connector).
		Scan(&target, &app, &project, &environment, &der, &fingerprint)
	ref.ProjectID, ref.EnvironmentID = project.Bytes, environment.Bytes
	position := rolloutPosition(ref, app.Bytes)
	if errors.Is(err, pgx.ErrNoRows) {
		return workloadEvidenceAuthority{}, nil
	}
	if err != nil {
		return workloadEvidenceAuthority{}, databaseError("could not verify workload observation authority", err)
	}
	public, key, err := certifiedIdentityKey(der, fingerprint)
	if err != nil || hex.EncodeToString(key[:]) != keyID {
		return workloadEvidenceAuthority{}, errcode.AGENT003
	}
	signed, err := verify(public)
	return workloadEvidenceAuthority{target: target.Bytes, signed: signed, position: position}, err
}

// matchesRolloutWorkloadEvidence accepts reports about the prepared candidate of the target
// the rollout is working on, from its verification until the previous instance is retired.
func matchesRolloutWorkloadEvidence(run *releases.Run, proof runtime.WorkloadEvidence, target work.ID) bool {
	if run == nil || run.Current == nil {
		return false
	}
	cmd := run.Current
	if phase := cmd.Token.Phase; phase != releases.Verify && phase != releases.Shift && phase != releases.Drain {
		return false
	}
	kind, logical := work.RuntimeDocker, proof.Step
	if proof.Connector {
		kind = work.RuntimeKubernetes
	} else if step, delivery, paired := work.DockerPullStep(proof.Step); paired {
		if delivery {
			return false
		}
		logical = step
	}
	prepared, found := lastPrepared(run, cmd.Token.Target)
	return found && cmd.Token.OperationID == proof.Operation && cmd.Token.Target.TargetID == target &&
		cmd.Token.Target.AgentID == proof.Agent && cmd.Token.Target.Kind == kind &&
		cmd.Desired.ID == proof.Revision && cmd.Desired.Digest == proof.ImageDigest && cmd.Ordinal == proof.RestartOrdinal &&
		work.StepNumber(prepared.Token.Sequence-1) == logical && !proof.ObservedAt.Before(prepared.ObservedAt)
}

// lastPrepared returns the successful Prepare that opened the target's current candidate.
func lastPrepared(run *releases.Run, target work.TargetRef) (releases.Result, bool) {
	for _, result := range slices.Backward(run.Results) {
		if result.Token.Target != target {
			break
		}
		if result.Token.Phase == releases.Prepare {
			return result, result.Effect == releases.Succeeded
		}
	}
	return releases.Result{}, false
}

func (tx *tenantTx) writeRolloutWorkloadEvidence(ctx context.Context, proof runtime.WorkloadEvidence,
	authority workloadEvidenceAuthority, signature []byte) error {
	digest := sha256.Sum256(authority.signed)
	_, err := tx.raw.Exec(ctx, `
INSERT INTO rollout_workload_evidence (org_id, operation_id, step_no, target_id, agent_id, session_id, report_sequence, observed_at,
    work_digest, report_digest, restart_ordinal, report_signing_bytes, report_signature)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
ON CONFLICT (org_id, operation_id, step_no, target_id, session_id, report_sequence) DO NOTHING`,
		authority.position.OrgID, postgresID(proof.Operation), signedStepNumber(uint32(proof.Step)), postgresID(authority.target), postgresID(proof.Agent),
		postgresID(proof.Session), signedStepGeneration(proof.Sequence), timestamp(proof.ObservedAt), proof.WorkDigest[:],
		digest[:], signedStepGeneration(proof.RestartOrdinal), authority.signed, signature)
	return databaseError("could not record candidate workload evidence", err)
}

// ReadinessReport is one stored ready report. Readers verify the signature again before use.
type ReadinessReport struct {
	SigningBytes, Signature []byte
}

const readinessReportLimit = 256

func readReadinessReports(ctx context.Context, tx pgx.Tx, org, operation, target pgtype.UUID, step int32) ([]ReadinessReport, error) {
	rows, err := tx.Query(ctx, `
SELECT report_signing_bytes, report_signature FROM rollout_workload_evidence
WHERE org_id=$1 AND operation_id=$2 AND step_no=$3 AND target_id=$4
ORDER BY observed_at DESC LIMIT $5`, org, operation, step, target, readinessReportLimit)
	if err != nil {
		return nil, databaseError("could not read candidate readiness reports", err)
	}
	reports, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (ReadinessReport, error) {
		var report ReadinessReport
		err := row.Scan(&report.SigningBytes, &report.Signature)
		return report, err
	})
	return reports, databaseError("could not read candidate readiness reports", err)
}

// CandidateReadiness holds the stored ready reports of one prepared candidate, newest first,
// with the identity key its node currently reports under.
type CandidateReadiness struct {
	NodeKey    [32]byte
	PreparedAt time.Time
	Reports    []ReadinessReport
}

func (store *Store) CandidateReadiness(ctx context.Context, prepared ports.StepKey, target, agent ports.ID) (CandidateReadiness, error) {
	return store.candidateReports(ctx, prepared, target, agent, func(tx pgx.Tx, _ time.Time) ([]ReadinessReport, error) {
		return readReadinessReports(ctx, tx, postgresID(prepared.OrganizationID),
			postgresID(ports.ID(prepared.OperationID)), postgresID(target), signedStepNumber(uint32(prepared.Step)))
	})
}

// CandidateWindowReports holds every stored report of one prepared candidate
// observed from its Prepare completion through until, newest first. Unlike
// CandidateReadiness it is not capped, so a failure is classified on the whole
// readiness window (E2E-06 ruling R-1).
func (store *Store) CandidateWindowReports(ctx context.Context, prepared ports.StepKey, target, agent ports.ID,
	until time.Time) (CandidateReadiness, error) {
	return store.candidateReports(ctx, prepared, target, agent, func(tx pgx.Tx, preparedAt time.Time) ([]ReadinessReport, error) {
		rows, err := tx.Query(ctx, `
SELECT report_signing_bytes, report_signature FROM rollout_workload_evidence
WHERE org_id=$1 AND operation_id=$2 AND step_no=$3 AND target_id=$4 AND observed_at >= $5 AND observed_at <= $6
ORDER BY observed_at DESC`, postgresID(prepared.OrganizationID), postgresID(ports.ID(prepared.OperationID)),
			signedStepNumber(uint32(prepared.Step)), postgresID(target), timestamp(preparedAt), timestamp(until))
		if err != nil {
			return nil, databaseError("could not read candidate window reports", err)
		}
		reports, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (ReadinessReport, error) {
			var report ReadinessReport
			err := row.Scan(&report.SigningBytes, &report.Signature)
			return report, err
		})
		return reports, databaseError("could not read candidate window reports", err)
	})
}

func (store *Store) candidateReports(ctx context.Context, prepared ports.StepKey, target, agent ports.ID,
	read func(pgx.Tx, time.Time) ([]ReadinessReport, error)) (CandidateReadiness, error) {
	var result CandidateReadiness
	err := store.inWorkerTx(ctx, prepared.OrganizationID, func(tx pgx.Tx, _ *sqlgen.Queries) error {
		var der, fingerprint []byte
		err := tx.QueryRow(ctx, `
SELECT c.certificate_chain_der, a.public_key_fingerprint::bytea, r.committed_at
FROM agents a
JOIN agent_certificates c ON (c.org_id, c.agent_id) = (a.org_id, a.id)
    AND (c.enrollment_generation, c.trust_generation) = (a.enrollment_generation, a.trust_generation)
JOIN work_receipts r ON (r.org_id, r.agent_id, r.target_id) = (a.org_id, a.id, a.target_id)
    AND (r.operation_id, r.step_no, r.phase) = ($5, $6, 'Completed') AND r.result_code IS NULL
WHERE a.org_id=$1 AND a.id=$2 AND a.target_id=$3 AND a.trust_generation=$4 AND a.approved_at IS NOT NULL AND a.revoked_at IS NULL
    AND c.activated_at IS NOT NULL AND c.revoked_at IS NULL AND c.expires_at > statement_timestamp()
ORDER BY c.issued_at DESC, c.serial DESC LIMIT 1`, postgresID(prepared.OrganizationID), postgresID(agent), postgresID(target),
			signedStepGeneration(uint64(prepared.TrustGeneration)), postgresID(ports.ID(prepared.OperationID)),
			signedStepNumber(uint32(prepared.Step))).Scan(&der, &fingerprint, &result.PreparedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return errcode.AGENT003
		}
		if err != nil {
			return databaseError("could not read the candidate node identity", err)
		}
		if result.NodeKey, _, err = certifiedIdentityKey(der, fingerprint); err != nil {
			return errcode.AGENT003
		}
		result.Reports, err = read(tx, result.PreparedAt)
		return err
	})
	return result, err
}

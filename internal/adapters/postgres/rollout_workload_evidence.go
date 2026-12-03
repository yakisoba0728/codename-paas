package postgres

import (
	"context"
	"encoding/hex"
	"errors"
	"math"

	"github.com/codename-dev/codename/internal/domain/releases"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

const rolloutWorkloadAuthority = `
SELECT i.target_id, o.subject_id, o.project_id, o.environment_id, c.certificate_chain_der, a.public_key_fingerprint::bytea
FROM step_signing_intents i
JOIN operations o ON (o.org_id, o.id) = (i.org_id, i.operation_id)
JOIN organizations org ON org.id = o.org_id
JOIN installations install ON install.id = org.installation_id
JOIN work_receipts r ON (r.org_id, r.operation_id, r.step_no, r.sequence_no) = (i.org_id, i.operation_id, i.step_no, i.sequence_no)
JOIN agents a ON (a.org_id, a.id, a.target_id) = (i.org_id, i.agent_id, i.target_id)
JOIN targets t ON (t.org_id, t.id) = (i.org_id, i.target_id)
JOIN agent_progress_checkpoints p ON (p.org_id, p.agent_id) = (i.org_id, i.agent_id)
JOIN agent_certificates c ON (c.org_id, c.agent_id) = (i.org_id, i.agent_id)
    AND c.enrollment_generation = i.enrollment_generation AND c.trust_generation = i.trust_generation
JOIN resource_fences f ON (f.org_id, f.target_id, f.resource_id) = (i.org_id, i.target_id, i.resource_id)
    AND f.resource_generation = i.resource_generation AND f.fence_token = i.resource_fence AND f.work_digest = i.work_digest
WHERE i.org_id=$1 AND i.operation_id=$2 AND i.step_no=$3 AND i.agent_id=$4 AND i.resource_id=$5
    AND i.resource_generation=$6 AND i.work_digest=$7 AND i.authorized_action='EnsureRevision' AND i.role='workload'
    AND r.phase='Completed' AND r.result_code IS NULL AND r.report_counter <= $8
    AND p.active_session_id=$9 AND p.counter >= $8
    AND (p.enrollment_generation,p.trust_generation) = (i.enrollment_generation,i.trust_generation)
    AND (a.enrollment_generation,a.trust_generation) = (i.enrollment_generation,i.trust_generation)
    AND a.approved_at IS NOT NULL AND a.revoked_at IS NULL AND a.approved_roles @> ARRAY['workload']::agent_role[]
    AND t.runtime='docker' AND o.action IN ('planAppDeploy', 'planAppRestart') AND o.scope_kind='environment'
    AND o.finished_at IS NULL AND o.cancel_requested_at IS NULL AND o.phase='Prepare'
    AND c.activated_at IS NOT NULL AND c.revoked_at IS NULL AND c.issued_at <= statement_timestamp()
    AND c.expires_at > statement_timestamp() AND install.id=$10 AND install.trust_generation=i.trust_generation
    AND NOT (install.issuance_locked OR install.restore_locked OR install.upgrade_failed_locked)
ORDER BY c.issued_at DESC, c.serial DESC LIMIT 1`

func (tx *tenantTx) RecordRolloutWorkloadEvidence(ctx context.Context, proof runtime.WorkloadEvidence, keyID string,
	verify func([32]byte) (work.Digest, error)) error {
	if tx.store.role != Worker || verify == nil || proof.Counter > math.MaxInt64 || proof.Sequence > math.MaxInt64 ||
		proof.Step > math.MaxInt32 || proof.Generation > math.MaxInt64 || proof.RestartOrdinal > math.MaxInt64 {
		return errcode.AGENT003
	}
	if err := tx.queries.ShareTrustLock(ctx, postgresID(tx.store.installation)); err != nil {
		return databaseError("could not lock workload observation trust", err)
	}
	scope := tx.session.scope.Ref()
	authority, err := tx.workloadEvidenceAuthority(ctx, scope, proof, keyID, verify)
	if err != nil || authority.digest == (work.Digest{}) {
		return err
	}
	state, err := tx.readRollout(ctx, authority.position)
	if err != nil || !matchesRolloutWorkloadEvidence(state.Run, proof, authority.target) {
		return err
	}
	return tx.writeRolloutWorkloadEvidence(ctx, proof, authority)
}

type workloadEvidenceAuthority struct {
	target   work.ID
	digest   work.Digest
	position sqlgen.ReadRolloutCheckpointParams
}

func (tx *tenantTx) workloadEvidenceAuthority(ctx context.Context, ref model.ScopeRef, proof runtime.WorkloadEvidence, keyID string,
	verify func([32]byte) (work.Digest, error)) (workloadEvidenceAuthority, error) {
	var target, app, project, environment pgtype.UUID
	var der, fingerprint []byte
	err := tx.raw.QueryRow(ctx, rolloutWorkloadAuthority, tx.org(), postgresID(proof.Operation), signedStepNumber(uint32(proof.Step)),
		postgresID(proof.Agent), postgresID(proof.Resource), signedStepGeneration(uint64(proof.Generation)),
		proof.WorkDigest[:], signedStepGeneration(proof.Counter), postgresID(proof.Session), postgresID(tx.store.installation)).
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
	digest, err := verify(public)
	return workloadEvidenceAuthority{target: target.Bytes, digest: digest, position: position}, err
}

func matchesRolloutWorkloadEvidence(run *releases.Run, proof runtime.WorkloadEvidence, target work.ID) bool {
	if run == nil || run.Current == nil || run.Current.Token.Phase != releases.Verify || len(run.Results) == 0 {
		return false
	}
	prepared := run.Results[len(run.Results)-1]
	cmd := run.Current
	return cmd.Token.OperationID == proof.Operation && cmd.Token.Target.TargetID == target && cmd.Token.Target.AgentID == proof.Agent &&
		cmd.Token.Target.Kind == work.RuntimeDocker && cmd.Desired.ID == proof.Revision && cmd.Desired.Digest == proof.ImageDigest &&
		cmd.Ordinal == proof.RestartOrdinal && prepared.Token.Phase == releases.Prepare && prepared.Effect == releases.Succeeded &&
		prepared.Token.Target == cmd.Token.Target && prepared.Token.Sequence+1 == cmd.Token.Sequence &&
		!proof.ObservedAt.Before(prepared.ObservedAt)
}

func (tx *tenantTx) writeRolloutWorkloadEvidence(ctx context.Context, proof runtime.WorkloadEvidence, authority workloadEvidenceAuthority) error {
	_, err := tx.raw.Exec(ctx, `
INSERT INTO rollout_workload_evidence (org_id, operation_id, step_no, target_id, agent_id, session_id, report_sequence, observed_at,
    work_digest, report_digest, restart_ordinal)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
ON CONFLICT (org_id, operation_id, step_no, target_id) DO UPDATE
SET session_id=excluded.session_id, report_sequence=excluded.report_sequence, observed_at=excluded.observed_at, report_digest=excluded.report_digest
WHERE rollout_workload_evidence.observed_at < excluded.observed_at
    AND (rollout_workload_evidence.session_id <> excluded.session_id
         OR rollout_workload_evidence.report_sequence < excluded.report_sequence)`,
		authority.position.OrgID, postgresID(proof.Operation), signedStepNumber(uint32(proof.Step)), postgresID(authority.target), postgresID(proof.Agent),
		postgresID(proof.Session), signedStepGeneration(proof.Sequence), timestamp(proof.ObservedAt), proof.WorkDigest[:],
		authority.digest[:], signedStepGeneration(proof.RestartOrdinal))
	return databaseError("could not record candidate workload evidence", err)
}

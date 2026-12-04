package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type SignedBuildIntent struct {
	Project, Environment work.ID
	Nonce                [32]byte
	Input, Signature     []byte
	KeyID                string
	Issued, Expires      time.Time
	Policy               work.Generation
}

func (tx *AgentTx) SignedBuildIntent(ctx context.Context, receipt CommittedNodeReceipt) (SignedBuildIntent, error) {
	var result SignedBuildIntent
	var project, environment pgtype.UUID
	var nonce []byte
	var policy int64
	err := tx.tx.QueryRow(ctx, `
SELECT o.project_id, o.environment_id, i.nonce, i.canonical_input, i.issued_at, i.expires_at, i.policy_generation::bigint,
       s.key_id, s.signature
FROM signed_envelopes AS s
JOIN step_signing_intents AS i USING (org_id, operation_id, step_no, sequence_no)
JOIN operations AS o ON (o.org_id, o.id) = (i.org_id, i.operation_id)
WHERE i.org_id=$1 AND i.operation_id=$2 AND i.step_no=$3 AND i.sequence_no=$4
  AND i.agent_id=$5 AND i.authorized_action IN ('RunBuild','DeliverSecret') AND i.role='builder'
  AND o.scope_kind='environment' AND o.action='planAppDeploy'`,
		postgresID(tx.scope.Org), postgresID(receipt.Operation), signedStepNumber(receipt.Step), signedStepGeneration(receipt.Sequence),
		postgresID(tx.scope.Agent)).Scan(&project, &environment, &nonce, &result.Input,
		&result.Issued, &result.Expires, &policy, &result.KeyID, &result.Signature)
	if err != nil {
		return result, rowError("could not read signed build intent", err)
	}
	if len(nonce) != len(result.Nonce) {
		return result, ErrTenantScope
	}
	result.Project, result.Environment = project.Bytes, environment.Bytes
	result.Policy = work.Generation(unsignedCounter(policy))
	copy(result.Nonce[:], nonce)
	return result, nil
}

func (tx *AgentTx) SaveVerifiedBuild(ctx context.Context, receipt CommittedNodeReceipt, build work.VerifiedBuild) error {
	_, err := tx.tx.Exec(ctx, `
INSERT INTO verified_builder_evidence (org_id, id, source_id, operation_id, step_no, sequence_no, approved_ref, verified_commit, image_digest)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, postgresID(tx.scope.Org), postgresID(receipt.Resource),
		postgresID(build.Source), postgresID(receipt.Operation), signedStepNumber(receipt.Step), signedStepGeneration(receipt.Sequence),
		build.Ref, build.Commit, build.Image[:])
	return databaseError("could not record verified builder evidence", err)
}

func (tx *AgentTx) PendingBuilderWork(ctx context.Context, identity AgentIdentityRow) (CommittedNodeReceipt, SignedBuildIntent, error) {
	rows, err := tx.tx.Query(ctx, `
SELECT i.operation_id, i.step_no, i.sequence_no::bigint, i.resource_id, i.resource_generation::bigint,
       i.attempt, i.lease_fence::bigint, i.resource_fence::bigint, i.work_digest::bytea,
       o.project_id, o.environment_id, i.nonce, i.canonical_input, i.issued_at, i.expires_at,
       i.policy_generation::bigint, s.key_id, s.signature
FROM signed_envelopes AS s
JOIN step_signing_intents AS i USING (org_id, operation_id, step_no, sequence_no)
JOIN operation_steps AS step USING (org_id, operation_id, step_no)
JOIN operations AS o ON (o.org_id,o.id)=(i.org_id,i.operation_id)
JOIN environments AS env ON (env.org_id,env.project_id,env.id)=(o.org_id,o.project_id,o.environment_id)
JOIN organizations AS org ON org.id=env.org_id
JOIN change_plans AS p ON (p.org_id,p.id,p.plan_digest)=(o.org_id,o.plan_id,o.plan_digest)
WHERE i.org_id=$1 AND i.agent_id=$2 AND i.target_id=$3 AND i.trust_generation=$4 AND i.enrollment_generation=$5
  AND i.role='builder' AND i.authorized_action IN ('DeliverSecret','RunBuild')
  AND p.phase='Applied' AND p.action=o.action AND o.action='planAppDeploy' AND o.scope_kind='environment'
  AND o.phase IN ('Queued','Resolve','Build','Publish') AND o.cancel_requested_at IS NULL
  AND o.policy_generation=greatest(org.policy_generation,env.policy_generation) AND i.policy_generation=o.policy_generation
  AND o.trust_generation=i.trust_generation AND step.completed_at IS NULL
  AND step.attempt=i.attempt AND step.lease_fence=i.lease_fence AND step.lease_expires_at>statement_timestamp()
  AND i.expires_at>statement_timestamp()
  AND NOT EXISTS (
    SELECT FROM work_receipts r WHERE (r.org_id,r.operation_id,r.step_no,r.sequence_no)=(i.org_id,i.operation_id,i.step_no,i.sequence_no)
  )
ORDER BY s.signed_at, i.operation_id, i.step_no`,
		postgresID(tx.scope.Org), postgresID(tx.scope.Agent), postgresID(identity.Target), signedStepGeneration(identity.Trust),
		signedStepGeneration(identity.Enrollment))
	if err != nil {
		return CommittedNodeReceipt{}, SignedBuildIntent{}, databaseError("could not read pending builder work", err)
	}
	candidates, err := pgx.CollectRows(rows, scanPendingBuilderWork)
	if err != nil {
		return CommittedNodeReceipt{}, SignedBuildIntent{}, databaseError("could not read pending builder work", err)
	}
	for _, candidate := range candidates {
		err := tx.currentBuilderApproval(ctx, candidate.Receipt.Operation, work.Generation(identity.Trust))
		switch {
		case err == nil:
			return candidate.Receipt, candidate.Intent, nil
		case errors.Is(err, ErrNotFound), errors.Is(err, ErrTenantScope):
			continue
		default:
			return CommittedNodeReceipt{}, SignedBuildIntent{}, err
		}
	}
	return CommittedNodeReceipt{}, SignedBuildIntent{}, ErrNotFound
}

func scanPendingBuilderWork(row pgx.CollectableRow) (PendingBuildEvidence, error) {
	var receipt CommittedNodeReceipt
	var intent SignedBuildIntent
	var operation, resource, project, environment pgtype.UUID
	var step, attempt int32
	var sequence, generation, leaseFence, resourceFence, policy int64
	var digest, nonce []byte
	err := row.Scan(&operation, &step, &sequence, &resource, &generation, &attempt, &leaseFence, &resourceFence, &digest,
		&project, &environment, &nonce, &intent.Input, &intent.Issued, &intent.Expires, &policy, &intent.KeyID, &intent.Signature)
	if err != nil {
		return PendingBuildEvidence{}, err
	}
	if len(nonce) != len(intent.Nonce) || len(digest) != len(receipt.WorkDigest) {
		return PendingBuildEvidence{}, ErrTenantScope
	}
	receipt.Resource, receipt.Operation, receipt.WorkDigest = resource.Bytes, operation.Bytes, work.Digest(digest)
	receipt.Generation, receipt.Sequence = unsignedCounter(generation), unsignedCounter(sequence)
	receipt.LeaseFence, receipt.ResourceFence = unsignedCounter(leaseFence), unsignedCounter(resourceFence)
	receipt.Step, receipt.Attempt = unsignedStepNumber(step), unsignedStepNumber(attempt)
	intent.Project, intent.Environment = project.Bytes, environment.Bytes
	intent.Policy = work.Generation(unsignedCounter(policy))
	copy(intent.Nonce[:], nonce)
	return PendingBuildEvidence{Receipt: receipt, Intent: intent}, nil
}

func (tx *AgentTx) currentBuilderApproval(ctx context.Context, operation work.ID, trust work.Generation) error {
	step := SigningStepTx{tx: tx.tx, installation: tx.scope.Installation, key: ports.StepKey{
		OrganizationID: tx.scope.Org, OperationID: ports.OperationID(operation), TrustGeneration: trust,
	}}
	_, err := step.BuildApproval(ctx)
	return err
}

type PendingBuildEvidence struct {
	Receipt CommittedNodeReceipt
	Intent  SignedBuildIntent
}

func (tx *SigningStepTx) PendingBuildEvidence() *PendingBuildEvidence { return tx.builder }

func (tx *AgentTx) BuilderExecutionExpiry(ctx context.Context, receipt CommittedNodeReceipt) (time.Time, error) {
	var expiry time.Time
	var trust int64
	err := tx.tx.QueryRow(ctx, `
SELECT step.lease_expires_at,intent.trust_generation::bigint
FROM step_signing_intents intent
JOIN operation_steps step USING (org_id,operation_id,step_no,attempt,lease_fence)
JOIN operations op ON (op.org_id,op.id)=(intent.org_id,intent.operation_id)
JOIN organizations org ON org.id=op.org_id
JOIN environments env ON (env.org_id,env.id,env.project_id)=(op.org_id,op.environment_id,op.project_id)
JOIN resource_fences fence ON (fence.org_id,fence.target_id,fence.resource_id)
                            =(intent.org_id,intent.target_id,intent.resource_id)
WHERE intent.org_id=$1 AND intent.operation_id=$2 AND intent.step_no=$3 AND intent.sequence_no=$4
  AND intent.agent_id=$5 AND intent.role='builder' AND step.completed_at IS NULL
  AND (fence.resource_generation,fence.fence_token,fence.work_digest)
      =(intent.resource_generation,intent.resource_fence,intent.work_digest)
  AND step.lease_expires_at > statement_timestamp() AND op.cancel_requested_at IS NULL
  AND op.phase IN ('Queued','Resolve','Build','Publish')
  AND intent.trust_generation=op.trust_generation AND intent.policy_generation=greatest(org.policy_generation,env.policy_generation)`,
		postgresID(tx.scope.Org), postgresID(receipt.Operation), signedStepNumber(receipt.Step),
		signedStepGeneration(receipt.Sequence), postgresID(tx.scope.Agent)).Scan(&expiry, &trust)
	if err != nil {
		return time.Time{}, rowError("could not renew verified builder work", err)
	}
	return expiry, tx.currentBuilderApproval(ctx, receipt.Operation, work.Generation(unsignedCounter(trust)))
}

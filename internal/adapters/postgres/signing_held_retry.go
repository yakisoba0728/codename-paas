package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type HeldRetrySigningEvidence struct {
	Plan, Resolution work.ID
	PriorAttempt     uint32
	PriorLeaseFence  work.ResourceFence
	Issued, Expires  time.Time
	Nonce            [32]byte
	Signature        []byte
	KeyID            string
}

// HeldRetryEvidence independently recomputes the applied review under signer-role
// reads. The signer needs neither the worker's claim nor the presentation JSON.
func (tx *SigningStepTx) HeldRetryEvidence(ctx context.Context, step ManagedStepEvidence) (HeldRetrySigningEvidence, error) {
	var result HeldRetrySigningEvidence
	if step.Lease.Attempt <= 1 {
		return result, nil
	}
	key := tx.key
	intents, err := readHeldIntentEvidence(ctx, tx.tx, key.OrganizationID, key.OperationID)
	if err != nil {
		return result, err
	}
	scope := model.ScopeRef{InstallationID: tx.installation, OrganizationID: key.OrganizationID}
	if err := fenceQuarantinedHeldIntents(ctx, scope, intents, func(ctx context.Context, identity ports.IdentityQuarantineRef) (bool, error) {
		return heldIdentityQuarantined(ctx, tx.tx, identity)
	}); err != nil {
		return result, err
	}
	hold, err := reviewHeldIntents(key.OperationID, intents, deploy.Retry)
	if err != nil || hold.Step != key.Step || hold.Retry.WorkDigest != step.Lease.WorkDigest ||
		step.Lease.Attempt != unsignedStepNumber(hold.Retry.Attempt)+1 || hold.Retry.Agent != step.Agent || hold.Retry.Target != step.Target {
		return result, nil
	}
	var parentPlan, project, env pgtype.UUID
	var action string
	err = tx.tx.QueryRow(ctx, `SELECT plan_id,project_id,environment_id,action FROM operations
WHERE (org_id,id,trust_generation)=($1,$2,$3) AND cancel_requested_at IS NULL`,
		postgresID(key.OrganizationID), postgresID(work.ID(key.OperationID)), signedStepGeneration(uint64(key.TrustGeneration))).
		Scan(&parentPlan, &project, &env, &action)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, nil
	}
	if err != nil {
		return result, databaseError("could not find the retry parent", err)
	}
	op := model.Operation{ID: key.OperationID, PlanID: model.PlanID(parentPlan.Bytes), Action: model.Action(action), Generation: 1,
		Scope:  model.ScopeRef{InstallationID: tx.installation, OrganizationID: key.OrganizationID, ProjectID: project.Bytes, EnvironmentID: env.Bytes},
		Status: model.PhaseChange{Phase: model.OperationHeld, Reason: model.ReasonResultUnknown}}
	snapshot, err := snapshotHeldReview(op, hold)
	if err != nil {
		return result, err
	}
	binding, err := deploy.HeldReviewDigest(snapshot)
	if err != nil {
		return result, err
	}
	return tx.readHeldRetrySigningEvidence(ctx, step, hold.Retry, binding)
}

func (tx *SigningStepTx) readHeldRetrySigningEvidence(ctx context.Context, step ManagedStepEvidence, retry heldRetryBinding,
	binding work.Digest) (HeldRetrySigningEvidence, error) {
	key := tx.key
	var result HeldRetrySigningEvidence
	var plan, resolution pgtype.UUID
	var fence int64
	var nonce []byte
	err := tx.tx.QueryRow(ctx, `
SELECT p.id,child.id,i.lease_fence::bigint,i.issued_at,i.expires_at,i.nonce,e.signature,e.key_id
FROM operations child
JOIN change_plans p ON (p.org_id,p.id,p.plan_digest)=(child.org_id,child.plan_id,child.plan_digest)
JOIN step_signing_intents i ON (i.org_id,i.operation_id)=(child.org_id,child.subject_id)
JOIN signed_envelopes e ON (e.org_id,e.operation_id,e.step_no,e.sequence_no)=(i.org_id,i.operation_id,i.step_no,i.sequence_no)
WHERE (child.org_id,child.subject_id,child.project_id,child.environment_id)=($1,$2,$3,$4)
  AND child.subject_kind='Operation' AND child.action='planResolveHeldOperation'
  AND child.authority='managed' AND child.cancel_requested_at IS NULL AND child.phase='Succeeded'
  AND p.action=child.action AND p.subject_id=child.subject_id AND p.actor_id=child.actor_id
  AND p.actor_kind='human' AND p.phase='Applied' AND p.typed_input->>'resolution'='retry' AND p.diff_digest=$5
  AND (i.step_no,i.attempt,i.work_digest,i.agent_id,i.target_id,i.resource_id,i.resource_generation,i.resource_fence)=
      ($6,$7,$8,$9,$10,$11,$12,$13)
  AND (i.trust_generation,i.enrollment_generation,i.canonical_input)=($14,$15,$16)
  AND NOT EXISTS (SELECT FROM work_receipts r WHERE (r.org_id,r.operation_id,r.step_no)=(i.org_id,i.operation_id,i.step_no)
      AND r.phase='Completed')
LIMIT 1`, postgresID(key.OrganizationID), postgresID(work.ID(key.OperationID)), postgresID(step.Project), postgresID(step.Environment),
		binding[:], signedStepNumber(uint32(key.Step)), retry.Attempt, retry.WorkDigest[:], postgresID(retry.Agent), postgresID(retry.Target),
		postgresID(step.Resource), signedStepGeneration(step.Generation), signedStepGeneration(step.Fence), retry.Trust, retry.Enrollment, step.Input).
		Scan(&plan, &resolution, &fence, &result.Issued, &result.Expires, &nonce, &result.Signature, &result.KeyID)
	if errors.Is(err, pgx.ErrNoRows) {
		return HeldRetrySigningEvidence{}, nil
	}
	if err != nil {
		return result, databaseError("could not check independently applied retry", err)
	}
	result.Plan, result.Resolution = plan.Bytes, resolution.Bytes
	result.PriorAttempt, result.PriorLeaseFence = unsignedStepNumber(retry.Attempt), work.ResourceFence(unsignedCounter(fence))
	result.Nonce = [32]byte(nonce)
	return result, nil
}

func (tx *SigningStepTx) HeldRetryCheckpointSession(ctx context.Context, request ports.HeldRetryAgentRequest) (work.ID, error) {
	var session work.ID
	err := tx.tx.QueryRow(ctx, `
SELECT c.active_session_id FROM agent_progress_checkpoints c
JOIN agents a ON (a.org_id,a.id)=(c.org_id,c.agent_id)
WHERE (c.org_id,c.agent_id,c.trust_generation,c.enrollment_generation)=($1,$2,$3,$4)
  AND a.target_id=$5 AND a.revoked_at IS NULL
  AND (a.trust_generation,a.enrollment_generation)=(c.trust_generation,c.enrollment_generation)`,
		postgresID(request.Scope.OrganizationID), postgresID(request.Agent), signedStepGeneration(uint64(request.Trust)),
		signedStepGeneration(uint64(request.Enrollment)), postgresID(request.Target)).Scan(&session)
	return session, databaseError("could not read signer checkpoint identity", err)
}

package postgres

import (
	"context"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/jackc/pgx/v5/pgtype"
)

type ShiftWorkload struct {
	Operation, Agent, Target, Server work.ID
	Enrollment, Generation, Fence    uint64
	Address                          string
	Step                             work.StepNumber
	Receipt                          RestartReceipt
}

// ShiftWorkload reads the candidate signer's own record of Prepare and a
// proposed completion. The caller verifies the node signature and semantics.
func (tx *SigningStepTx) ShiftWorkload(ctx context.Context, e ManagedStepEvidence) (ShiftWorkload, error) {
	var item ShiftWorkload
	var operation, agent, target, server pgtype.UUID
	var enrollment, gen, fence int64
	var step int32
	err := tx.tx.QueryRow(ctx, `
SELECT i.operation_id,i.agent_id,i.target_id,s.id,i.enrollment_generation::bigint,i.resource_generation::bigint,i.resource_fence::bigint,
       host(s.private_address),i.step_no,i.canonical_input,r.report_signing_bytes,r.report_signature
FROM signed_envelopes signed
JOIN step_signing_intents i USING (org_id,operation_id,step_no,sequence_no)
JOIN work_receipts r USING (org_id,operation_id,step_no,sequence_no)
JOIN targets t ON (t.org_id,t.id)=(i.org_id,i.target_id)
JOIN servers s ON (s.org_id,s.id)=(t.org_id,t.server_id)
JOIN placements p ON (p.org_id,p.id)=(i.org_id,$6)
JOIN placement_group_targets gt ON (gt.org_id,gt.group_id,gt.target_id)=(p.org_id,p.group_id,t.id)
WHERE (i.org_id,i.resource_id,i.trust_generation)=($1,$4,$5) AND i.step_no=ANY($3::integer[])
  AND i.operation_id=coalesce((
      SELECT child.subject_id FROM operations child
      JOIN change_plans plan ON (plan.org_id,plan.id,plan.plan_digest)=(child.org_id,child.plan_id,child.plan_digest)
      WHERE (child.org_id,child.id)=($1,$2) AND child.subject_kind='Operation' AND child.action='planResolveHeldOperation'
        AND plan.phase='Applied' AND plan.actor_kind='human' AND plan.typed_input->>'resolution'='retry'
  ),$2)
  AND i.role='workload' AND i.authorized_action='EnsureRevision' AND r.phase='Completed' AND r.result_code IS NULL
  AND s.private_address IS NOT NULL AND s.decommissioned_at IS NULL
  AND (p.server_pin IS NULL OR p.server_pin=s.id)
ORDER BY i.step_no DESC,i.sequence_no DESC LIMIT 1`, postgresID(tx.key.OrganizationID), postgresID(work.ID(tx.key.OperationID)),
		DockerPreparedSteps(e.LogicalStep-work.StepNumber(StageShift), e.PullVersion), postgresID(e.Service),
		signedStepGeneration(uint64(tx.key.TrustGeneration)), postgresID(e.Placement)).
		Scan(&operation, &agent, &target, &server, &enrollment, &gen, &fence, &item.Address, &step,
			&item.Receipt.Input, &item.Receipt.SigningBytes, &item.Receipt.Signature)
	item.Step = work.StepNumber(unsignedStepNumber(step))
	item.Operation, item.Agent, item.Target, item.Server = operation.Bytes, agent.Bytes, target.Bytes, server.Bytes
	item.Enrollment, item.Generation, item.Fence = unsignedCounter(enrollment), unsignedCounter(gen), unsignedCounter(fence)
	return item, lookupError(err)
}

type SignedRouteShift struct {
	Operation, Agent, Target    work.ID
	Step                        work.StepNumber
	Generation, Fence, Sequence uint64
	Trust, Enrollment           uint64
	Digest                      work.Digest
	Receipt                     RestartReceipt
}

func (tx *SigningStepTx) RouteShiftReceipt(ctx context.Context, e ManagedStepEvidence, current bool) (SignedRouteShift, bool, error) {
	operation := e.Shift.Operation
	if operation == (work.ID{}) {
		operation = work.ID(tx.key.OperationID)
	}
	return tx.routeReceipt(ctx, e.Shift.ID, `AND (CASE WHEN $6::boolean THEN
        (i.operation_id,i.step_no,i.resource_generation)=($3,$4,$5)
    ELSE i.resource_generation<$5 AND NOT (`+provedUnacceptedIntent+`) END)`,
		postgresID(operation), signedStepNumber(uint32(e.Shift.Step)), signedStepGeneration(e.Shift.Generation), current)
}

func (tx *SigningStepTx) DirectRoutePredecessor(ctx context.Context, e ManagedStepEvidence) (SignedRouteShift, bool, error) {
	// The new intent is still unsigned. Include any signed work at its
	// generation, such as a previous attempt or an earlier profile step.
	return tx.routeReceipt(ctx, e.Shift.ID, `AND i.resource_generation<=$3`, signedStepGeneration(e.Shift.Generation))
}

func (tx *SigningStepTx) routeReceipt(ctx context.Context, route work.ID, filter string, args ...any) (SignedRouteShift, bool, error) {
	var shift SignedRouteShift
	var operation, agent, target pgtype.UUID
	var step pgtype.Int4
	var generation, fence, sequence, trust, enrollment pgtype.Int8
	var digest []byte
	var found bool
	// The immediately preceding signed route generation must have a verified
	// completion before another generation can be sent.
	err := tx.tx.QueryRow(ctx, `
WITH issued AS (
    SELECT i.org_id,i.operation_id,i.step_no,i.sequence_no,i.canonical_input,
           i.resource_generation::bigint,i.resource_fence::bigint,i.work_digest::bytea,
           i.agent_id,i.target_id,i.trust_generation::bigint,i.enrollment_generation::bigint
    FROM signed_envelopes signed
    JOIN step_signing_intents i USING (org_id,operation_id,step_no,sequence_no)
    WHERE i.org_id=$1 AND i.resource_id=$2 AND i.role='edge' AND i.authorized_action='ApplyRoute'
      `+filter+`
    ORDER BY i.resource_generation DESC,i.resource_fence DESC,i.sequence_no DESC LIMIT 1
)
SELECT issued.operation_id IS NOT NULL,issued.operation_id,issued.step_no,issued.resource_generation,issued.resource_fence,
       coalesce(r.sequence_no,issued.sequence_no),issued.work_digest,issued.agent_id,issued.target_id,issued.trust_generation,issued.enrollment_generation,
       coalesce(issued.canonical_input,''::bytea),
       coalesce(r.report_signing_bytes,''::bytea),coalesce(r.report_signature,''::bytea)
FROM (SELECT 1) dummy LEFT JOIN issued ON true
LEFT JOIN LATERAL (
    SELECT r.sequence_no,r.report_signing_bytes,r.report_signature FROM work_receipts r
    JOIN step_signing_intents i USING (org_id,operation_id,step_no,sequence_no)
    WHERE (i.org_id,i.operation_id,i.step_no,i.work_digest,i.agent_id,i.target_id) =
        (issued.org_id,issued.operation_id,issued.step_no,issued.work_digest,issued.agent_id,issued.target_id)
      AND (i.trust_generation,i.enrollment_generation,i.resource_generation,i.resource_fence,i.canonical_input) =
        (issued.trust_generation,issued.enrollment_generation,issued.resource_generation,issued.resource_fence,issued.canonical_input)
      AND (r.phase='Completed' OR (r.phase='Rejected' AND r.sequence_no=issued.sequence_no))
    ORDER BY r.phase LIMIT 1
) r ON true`, append([]any{postgresID(tx.key.OrganizationID), postgresID(route)}, args...)...).
		Scan(&found, &operation, &step, &generation, &fence, &sequence, &digest, &agent, &target, &trust, &enrollment,
			&shift.Receipt.Input, &shift.Receipt.SigningBytes, &shift.Receipt.Signature)
	shift.Operation, shift.Step = operation.Bytes, work.StepNumber(unsignedStepNumber(step.Int32))
	shift.Generation, shift.Fence, shift.Sequence = unsignedCounter(generation.Int64), unsignedCounter(fence.Int64), unsignedCounter(sequence.Int64)
	shift.Agent, shift.Target = agent.Bytes, target.Bytes
	shift.Trust, shift.Enrollment = unsignedCounter(trust.Int64), unsignedCounter(enrollment.Int64)
	shift.Digest = digestValue(digest)
	return shift, found, databaseError("could not read signed route shifts", err)
}

// LockCurrentRouteTransition prevents signing an intent after the API changes
// its generation or edge target has already fenced it.
// In READ COMMITTED, the query takes a fresh snapshot after both lock waits.
func (tx *SigningStepTx) LockCurrentRouteTransition(ctx context.Context, shift DockerRouteShift) error {
	if err := lockRouteGeneration(ctx, tx.tx, tx.key.OrganizationID, shift.ID); err != nil {
		return err
	}
	if err := lockTransitionResource(ctx, tx.tx, tx.key.OrganizationID, shift.Target, shift.ID); err != nil {
		return err
	}
	var current bool
	err := tx.tx.QueryRow(ctx, `
SELECT EXISTS (
  SELECT FROM routes r JOIN resource_fences f ON (f.org_id,f.resource_id,f.resource_generation)=(r.org_id,r.id,r.route_generation)
  JOIN step_signing_intents i ON (i.org_id,i.target_id,i.resource_id,i.resource_generation,i.resource_fence,i.work_digest)
      =(f.org_id,f.target_id,f.resource_id,f.resource_generation,f.fence_token,f.work_digest)
  WHERE (r.org_id,r.id,r.route_generation,f.target_id,i.operation_id,i.step_no)=($1,$2,$3,$4,$5,$6)
    AND i.expires_at>clock_timestamp()
)`, postgresID(tx.key.OrganizationID), postgresID(shift.ID), signedStepGeneration(shift.Generation),
		postgresID(shift.Target), postgresID(work.ID(tx.key.OperationID)), signedStepNumber(uint32(shift.Step))).Scan(&current)
	if err != nil {
		return databaseError("could not recheck the route signing fence", err)
	}
	if !current {
		return errcode.RUN002
	}
	return nil
}

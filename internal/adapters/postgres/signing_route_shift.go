package postgres

import (
	"context"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/jackc/pgx/v5/pgtype"
)

type ShiftWorkload struct {
	Agent, Target, Server         work.ID
	Enrollment, Generation, Fence uint64
	Address                       string
	Receipt                       RestartReceipt
}

// ShiftWorkload reads the candidate signer's own record of Prepare and a
// proposed completion. The caller verifies the node signature and semantics.
func (tx *SigningStepTx) ShiftWorkload(ctx context.Context, e ManagedStepEvidence) (ShiftWorkload, error) {
	var item ShiftWorkload
	var agent, target, server pgtype.UUID
	var enrollment, gen, fence int64
	err := tx.tx.QueryRow(ctx, `
SELECT i.agent_id,i.target_id,s.id,i.enrollment_generation::bigint,i.resource_generation::bigint,i.resource_fence::bigint,
       host(s.private_address),i.canonical_input,r.report_signing_bytes,r.report_signature
FROM signed_envelopes signed
JOIN step_signing_intents i USING (org_id,operation_id,step_no,sequence_no)
JOIN work_receipts r USING (org_id,operation_id,step_no,sequence_no)
JOIN targets t ON (t.org_id,t.id)=(i.org_id,i.target_id)
JOIN servers s ON (s.org_id,s.id)=(t.org_id,t.server_id)
JOIN placements p ON (p.org_id,p.id)=(i.org_id,$6)
JOIN placement_group_targets gt ON (gt.org_id,gt.group_id,gt.target_id)=(p.org_id,p.group_id,t.id)
WHERE (i.org_id,i.operation_id,i.step_no,i.resource_id,i.trust_generation)=($1,$2,$3,$4,$5)
  AND i.role='workload' AND i.authorized_action='EnsureRevision' AND r.phase='Completed'
  AND s.private_address IS NOT NULL AND s.decommissioned_at IS NULL AND NOT s.isolation_degraded
  AND (p.server_pin IS NULL OR p.server_pin=s.id)
ORDER BY i.sequence_no DESC LIMIT 1`, postgresID(tx.key.OrganizationID), postgresID(work.ID(tx.key.OperationID)),
		signedStepNumber(uint32(RolloutStep(tx.key.Step, StagePrepare))), postgresID(e.Service),
		signedStepGeneration(uint64(tx.key.TrustGeneration)), postgresID(e.Placement)).
		Scan(&agent, &target, &server, &enrollment, &gen, &fence, &item.Address,
			&item.Receipt.Input, &item.Receipt.SigningBytes, &item.Receipt.Signature)
	item.Agent, item.Target, item.Server = agent.Bytes, target.Bytes, server.Bytes
	item.Enrollment, item.Generation, item.Fence = unsignedCounter(enrollment), unsignedCounter(gen), unsignedCounter(fence)
	return item, lookupError(err)
}

type SignedRouteShift struct {
	Operation                   work.ID
	Step                        work.StepNumber
	Generation, Fence, Sequence uint64
	Digest                      work.Digest
	Receipt                     RestartReceipt
}

func (tx *SigningStepTx) RouteShiftReceipt(ctx context.Context, e ManagedStepEvidence, current bool) (SignedRouteShift, bool, error) {
	var shift SignedRouteShift
	var operation pgtype.UUID
	var step pgtype.Int4
	var generation, fence, sequence pgtype.Int8
	var digest []byte
	var found bool
	// The immediately preceding signed route generation must have a verified
	// completion before another generation can be sent.
	err := tx.tx.QueryRow(ctx, `
WITH issued AS (
    SELECT i.org_id,i.operation_id,i.step_no,i.sequence_no,i.canonical_input,
           i.resource_generation::bigint,i.resource_fence::bigint,i.work_digest::bytea
    FROM signed_envelopes signed
    JOIN step_signing_intents i USING (org_id,operation_id,step_no,sequence_no)
    WHERE i.org_id=$1 AND i.resource_id=$2 AND i.role='edge' AND i.authorized_action='ApplyRoute'
      AND (CASE WHEN $6::boolean THEN (i.operation_id,i.step_no,i.resource_generation)=($3,$4,$5)
                ELSE i.resource_generation < $5 END)
    ORDER BY i.resource_generation DESC,i.resource_fence DESC LIMIT 1
)
SELECT issued.operation_id IS NOT NULL,issued.operation_id,issued.step_no,issued.resource_generation,issued.resource_fence,
       issued.sequence_no,issued.work_digest,coalesce(issued.canonical_input,''::bytea),
       coalesce(r.report_signing_bytes,''::bytea),coalesce(r.report_signature,''::bytea)
FROM (SELECT 1) dummy LEFT JOIN issued ON true
LEFT JOIN work_receipts r ON (r.org_id,r.operation_id,r.step_no,r.sequence_no)
    =(issued.org_id,issued.operation_id,issued.step_no,issued.sequence_no) AND r.phase='Completed'`,
		postgresID(tx.key.OrganizationID), postgresID(e.Shift.ID), postgresID(work.ID(tx.key.OperationID)),
		signedStepNumber(uint32(RolloutStep(tx.key.Step, StageShift))), signedStepGeneration(e.Shift.Generation), current).
		Scan(&found, &operation, &step, &generation, &fence, &sequence, &digest,
			&shift.Receipt.Input, &shift.Receipt.SigningBytes, &shift.Receipt.Signature)
	shift.Operation, shift.Step = operation.Bytes, work.StepNumber(unsignedStepNumber(step.Int32))
	shift.Generation, shift.Fence, shift.Sequence = unsignedCounter(generation.Int64), unsignedCounter(fence.Int64), unsignedCounter(sequence.Int64)
	shift.Digest = digestValue(digest)
	return shift, found, databaseError("could not read signed route shifts", err)
}

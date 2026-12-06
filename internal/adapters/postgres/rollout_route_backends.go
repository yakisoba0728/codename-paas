package postgres

import (
	"context"
	"errors"
	"math"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// CarriedSlot is another active slot of a replicated placement whose backend a
// route shift may keep.
type CarriedSlot struct {
	Server, Target work.ID
}

// CarriedRoute is the route state a slot's shift builds on. Prior is the latest
// signed route work of the route's edge before the shift. Found reports a
// successful completion of exactly that work; otherwise no backend is carried.
type CarriedRoute struct {
	Prior SignedRouteShift
	Found bool
	Slots []CarriedSlot
}

// The latest signed edge work for the route that may have run decides what the
// edge serves. Work the node journal proves it never accepted is skipped, as
// the signer's route baseline skips it, so both read the same last applied
// route. A discard's served check also skips work the edge only rejected.
// Only the chosen work's own successful completion can carry other slots'
// backends forward. An older completion is never used in place of a newer
// unsettled work.
const carriedRouteWork = `
WITH prior AS (
    SELECT i.org_id,i.operation_id,i.step_no,i.sequence_no,i.canonical_input,
           i.resource_generation,i.resource_fence,i.work_digest,
           i.agent_id,i.target_id,i.trust_generation,i.enrollment_generation
    FROM signed_envelopes signed
    JOIN step_signing_intents i USING (org_id,operation_id,step_no,sequence_no)
    WHERE i.org_id=$1 AND i.resource_id=$2 AND i.role='edge' AND i.authorized_action='ApplyRoute'
      AND NOT (i.operation_id=$3 AND i.step_no=$4) AND NOT (` + provedUnacceptedIntent + `)
      AND NOT ($7 AND ` + rejectedOnlyIntent + `)
    ORDER BY i.resource_generation DESC,i.resource_fence DESC,i.sequence_no DESC LIMIT 1
)
SELECT prior.operation_id,prior.step_no,prior.resource_generation::bigint,prior.resource_fence::bigint,done.sequence_no,
       prior.work_digest::bytea,prior.agent_id,prior.target_id,prior.trust_generation::bigint,
       prior.enrollment_generation::bigint,prior.canonical_input,done.report_signing_bytes,done.report_signature
FROM prior
JOIN LATERAL (
    SELECT r.sequence_no,r.report_signing_bytes,r.report_signature FROM work_receipts r
    JOIN step_signing_intents i USING (org_id,operation_id,step_no,sequence_no)
    WHERE (i.org_id,i.operation_id,i.step_no,i.work_digest,i.agent_id,i.target_id) =
        (prior.org_id,prior.operation_id,prior.step_no,prior.work_digest,prior.agent_id,prior.target_id)
      AND (i.trust_generation,i.enrollment_generation,i.resource_generation,i.resource_fence,i.canonical_input) =
        (prior.trust_generation,prior.enrollment_generation,prior.resource_generation,prior.resource_fence,prior.canonical_input)
      AND r.phase='Completed' AND r.result_code IS NULL
    ORDER BY r.sequence_no LIMIT 1
) done ON true
WHERE (prior.target_id,prior.agent_id)=($5,$6)`

// The other active slots of the placement, on hosts that are not
// decommissioned. The signer reads only granted server columns, so the worker
// applies the same filter and both sides derive the same backend set.
// rejectedOnlyIntent is signed work whose only terminal report is a rejection,
// so it had no effect on the edge.
const rejectedOnlyIntent = `(EXISTS (SELECT FROM work_receipts rejected
    WHERE (rejected.org_id,rejected.operation_id,rejected.step_no,rejected.sequence_no)=(i.org_id,i.operation_id,i.step_no,i.sequence_no)
      AND rejected.phase='Rejected')
AND NOT EXISTS (SELECT FROM work_receipts applied
    WHERE (applied.org_id,applied.operation_id,applied.step_no,applied.sequence_no)=(i.org_id,i.operation_id,i.step_no,i.sequence_no)
      AND applied.phase IN ('Accepted','Completed','ResultUnknown')))`

const carriedRouteSlots = `
SELECT a.server_id,a.target_id
FROM placements p
JOIN assignments a ON (a.org_id,a.placement_id,a.active_group_id)=(p.org_id,p.id,p.group_id)
JOIN servers host ON (host.org_id,host.id)=(a.org_id,a.server_id)
WHERE (p.org_id,p.id)=($1,$2) AND a.slot<>$3 AND a.slot BETWEEN 1 AND p.desired_replicas
  AND host.decommissioned_at IS NULL
ORDER BY a.slot`

func carriedRoute(ctx context.Context, tx pgx.Tx, org, operation work.ID, step work.StepNumber, shift DockerRouteShift,
	placement work.ID, slot uint32, skipRejected bool) (CarriedRoute, error) {
	var result CarriedRoute
	var prior, agent, target pgtype.UUID
	var priorStep int32
	var generation, fence, sequence, trust, enrollment int64
	var digest []byte
	err := tx.QueryRow(ctx, carriedRouteWork, postgresID(org), postgresID(shift.ID), postgresID(operation),
		signedStepNumber(uint32(step)), postgresID(shift.Target), postgresID(shift.Agent), skipRejected).
		Scan(&prior, &priorStep, &generation, &fence, &sequence, &digest, &agent, &target, &trust, &enrollment,
			&result.Prior.Receipt.Input, &result.Prior.Receipt.SigningBytes, &result.Prior.Receipt.Signature)
	if errors.Is(err, pgx.ErrNoRows) {
		return CarriedRoute{}, nil
	}
	if err != nil {
		return CarriedRoute{}, databaseError("could not read the carried route work", err)
	}
	result.Found = true
	result.Prior.Operation, result.Prior.Step = prior.Bytes, work.StepNumber(unsignedStepNumber(priorStep))
	result.Prior.Generation, result.Prior.Fence = unsignedCounter(generation), unsignedCounter(fence)
	result.Prior.Sequence, result.Prior.Digest = unsignedCounter(sequence), digestValue(digest)
	result.Prior.Agent, result.Prior.Target = agent.Bytes, target.Bytes
	result.Prior.Trust, result.Prior.Enrollment = unsignedCounter(trust), unsignedCounter(enrollment)
	if slot > math.MaxInt32 {
		return CarriedRoute{}, errcode.WORK001
	}
	rows, err := tx.Query(ctx, carriedRouteSlots, postgresID(org), postgresID(placement), int32(slot))
	if err != nil {
		return CarriedRoute{}, databaseError("could not read the carried route slots", err)
	}
	result.Slots, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (CarriedSlot, error) {
		var server, target pgtype.UUID
		err := row.Scan(&server, &target)
		return CarriedSlot{Server: server.Bytes, Target: target.Bytes}, err
	})
	return result, databaseError("could not read the carried route slots", err)
}

// CarriedDockerRoute reads what a replicated slot's route shift keeps from the
// route its edge already serves.
func (store *Store) CarriedDockerRoute(ctx context.Context, key ports.StepKey, step DockerStep, shift DockerRouteShift) (CarriedRoute, error) {
	var result CarriedRoute
	err := store.inWorkerTx(ctx, key.OrganizationID, func(tx pgx.Tx, _ *sqlgen.Queries) error {
		var err error
		result, err = carriedRoute(ctx, tx, key.OrganizationID, work.ID(key.OperationID), shift.Step, shift, step.Placement, step.Slot, false)
		return err
	})
	return result, err
}

// CarriedDockerRoute is the signer's read of the same state. The caller verifies
// the prior completion before carrying anything.
func (tx *SigningStepTx) CarriedDockerRoute(ctx context.Context, e ManagedStepEvidence) (CarriedRoute, error) {
	return carriedRoute(ctx, tx.tx, tx.key.OrganizationID, work.ID(tx.key.OperationID), tx.key.Step, e.Shift, e.Placement, e.Slot, false)
}

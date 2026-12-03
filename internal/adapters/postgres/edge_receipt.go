package postgres

import (
	"context"
	"errors"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/jackc/pgx/v5"
)

func (tx *tenantTx) finishEdgeReceipt(ctx context.Context, key ports.StepKey, receipt runtime.Receipt) error {
	org, operation := tx.org(), postgresID(work.ID(key.OperationID))
	var action string
	err := tx.raw.QueryRow(ctx, `SELECT action FROM operations WHERE org_id=$1 AND id=$2
		AND action IN ('planRouteSet','planRouteDelete')`, org, operation).Scan(&action)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return databaseError("could not read route operation", err)
	}
	result := "denied"
	if receipt.Outcome == runtime.OutcomeObserved {
		observed, err := tx.observeApprovedEdge(ctx, key, receipt.Resource, action == "planRouteDelete")
		if err != nil {
			return err
		}
		if observed {
			result = "allowed"
		}
	}
	_, err = tx.raw.Exec(ctx, `INSERT INTO audit_events
		(org_id,public_id,operation_id,request_id,action,result,safe_fields)
		VALUES ($1,gen_random_uuid(),$2,$2,'route.edge-result',$3,jsonb_build_object('generation',$4::bigint,'routeId',$5::uuid,'outcome',$6::text))`,
		org, operation, result, signedStepGeneration(uint64(receipt.Resource.Generation)), postgresID(receipt.Resource.ID), edgeOutcome(receipt.Outcome))
	return databaseError("could not audit edge route result", err)
}

func edgeOutcome(outcome runtime.Outcome) string {
	switch outcome {
	case runtime.OutcomeObserved:
		return "observed"
	case runtime.OutcomeRejected:
		return "rejected"
	case runtime.OutcomeUnknown:
		return "result-unknown"
	}
	return "invalid"
}

func (tx *tenantTx) observeApprovedEdge(ctx context.Context, key ports.StepKey, route work.ResourceRef, remove bool) (bool, error) {
	outcome, err := tx.raw.Exec(ctx, `
		UPDATE routes r SET observed_generation=r.route_generation, last_probe_at=clock_timestamp(),
		    tls_termination=CASE WHEN $5 THEN NULL ELSE 'edge' END
		FROM operations o JOIN change_plans p ON (p.org_id,p.id,p.plan_digest)=(o.org_id,o.plan_id,o.plan_digest)
		WHERE (r.org_id,r.project_id,r.environment_id,r.id)=(o.org_id,o.project_id,o.environment_id,o.subject_id)
		  AND r.org_id=$1 AND o.id=$2 AND r.id=$3 AND r.route_generation=$4 AND r.observed_generation<=r.route_generation
		  AND p.phase='Applied' AND p.typed_input->'routeExecution'->>'generation'=r.route_generation::text
		  AND r.exposure_mode='edge' AND r.dns_mode='manual'
		  AND (($5 AND r.pending_change='delete' AND r.pending_operation_id=o.id)
		       OR (NOT $5 AND r.pending_operation_id IS NULL))`, tx.org(), postgresID(work.ID(key.OperationID)),
		postgresID(route.ID), signedStepGeneration(uint64(route.Generation)), remove)
	if err != nil {
		return false, databaseError("could not commit route observation", err)
	}
	if outcome.RowsAffected() != 1 {
		return false, settleStep(ctx, tx.queries, key, sqlgen.OperationPhaseHeld, "result-unknown")
	}
	if remove {
		// Desired-state removal is finalized by API against this committed observation.
		return true, nil
	}
	return true, settleStep(ctx, tx.queries, key, sqlgen.OperationPhaseSucceeded, "")
}

func (tx *tenantTx) finishRoutePathReceipt(ctx context.Context, fence ports.LeaseFence, receipt ports.StepReceipt) (bool, error) {
	key := fence.Key
	var action string
	err := tx.raw.QueryRow(ctx, `SELECT authorized_action FROM step_signing_intents WHERE org_id=$1 AND operation_id=$2
		AND step_no=$3 AND attempt=$4 AND authorized_action IN ('ApplyRoute','EnsureTunnelConnector','RetireTunnelConnector')`, tx.org(), postgresID(work.ID(key.OperationID)),
		signedStepNumber(uint32(key.Step)), signedStepNumber(fence.Attempt)).Scan(&action)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, databaseError("could not classify edge child receipt", err)
	}
	event := "route.path-result"
	if action != "ApplyRoute" {
		event = "tunnel.connector-result"
	}
	result := receipt.Result
	// The parent owns compensation and outcome. Preserve the signed child report first.
	receipt.Result.Outcome = runtime.OutcomeObserved
	if err := finishStep(ctx, tx.queries, fence, receipt, false); err != nil {
		return true, err
	}
	_, err = tx.raw.Exec(ctx, `INSERT INTO audit_events (org_id,public_id,operation_id,request_id,action,result,safe_fields)
		VALUES ($1,gen_random_uuid(),$2,$2,$6,$3,jsonb_build_object('step',$4::integer,'outcome',$5::text))`,
		tx.org(), postgresID(work.ID(key.OperationID)), auditResultForRoute(result.Outcome),
		signedStepNumber(uint32(key.Step)), edgeOutcome(result.Outcome), event)
	return true, databaseError("could not append edge child audit", err)
}

func (store *Store) RoutePathOutcome(ctx context.Context, parent ports.ApprovedStepRef, step work.StepNumber) (runtime.Outcome, error) {
	if parent.Key != parent.Fence.Key || parent.Key.Step != 1 || step < 2 || step > 4 {
		return 0, ErrTenantScope
	}
	var outcome runtime.Outcome
	err := store.inWorkerTx(ctx, parent.Key.OrganizationID, func(tx pgx.Tx, q *sqlgen.Queries) error {
		locked, err := store.lockStep(ctx, q, parent.Key)
		if err != nil {
			return err
		}
		if !sameLease(locked, parent.Fence) || locked.AgentID.Valid {
			return ErrFenceLost
		}
		var phase string
		err = tx.QueryRow(ctx, `SELECT r.phase FROM work_receipts r JOIN operation_steps s USING (org_id,operation_id,step_no)
			JOIN step_signing_intents p ON (p.org_id,p.operation_id,p.step_no,p.sequence_no)=(r.org_id,r.operation_id,r.step_no,r.sequence_no)
			WHERE r.org_id=$1 AND r.operation_id=$2 AND r.step_no=$3 AND s.completed_at IS NOT NULL
			  AND p.authorized_action='ApplyRoute' AND r.phase IN ('Completed','Rejected','ResultUnknown')
			ORDER BY r.sequence_no DESC LIMIT 1`, postgresID(parent.Key.OrganizationID), postgresID(work.ID(parent.Key.OperationID)),
			signedStepNumber(uint32(step))).Scan(&phase)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return databaseError("could not read route path result", err)
		}
		outcome = map[string]runtime.Outcome{"Completed": runtime.OutcomeObserved, "Rejected": runtime.OutcomeRejected,
			"ResultUnknown": runtime.OutcomeUnknown}[phase]
		return nil
	})
	return outcome, err
}

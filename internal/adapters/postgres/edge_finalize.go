package postgres

import (
	"context"
	"encoding/hex"
	"errors"
	"math"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

const routeFinalized = "route.approved-finalized"

func (store *Store) ReadyRouteDeletion(ctx context.Context, key ports.StepKey) (*ports.RouteCompletion, error) {
	var evidence *ports.RouteCompletion
	err := store.inWorkerTx(ctx, key.OrganizationID, func(tx pgx.Tx, _ *sqlgen.Queries) error {
		var ready ports.RouteCompletion
		var route pgtype.UUID
		var generation int64
		var digest []byte
		var terminal bool
		err := tx.QueryRow(ctx, `SELECT o.subject_id,o.plan_digest,
			coalesce((p.typed_input->'routeExecution'->>'generation')::bigint,0),o.finished_at IS NOT NULL OR o.phase='Held'
			FROM operations o JOIN change_plans p ON (p.org_id,p.id,p.plan_digest)=(o.org_id,o.plan_id,o.plan_digest)
			LEFT JOIN routes r ON (r.org_id,r.id,r.pending_operation_id)=(o.org_id,o.subject_id,o.id)
			LEFT JOIN operation_steps s ON (s.org_id,s.operation_id,s.step_no)=(o.org_id,o.id,1)
			WHERE o.org_id=$1 AND o.id=$2 AND o.trust_generation=$3 AND o.action='planRouteDelete'
			  AND p.phase='Applied' AND p.typed_input ? 'routeExecution' AND o.cancel_requested_at IS NULL
			  AND (s.completed_at IS NOT NULL OR (r.pending_change='delete' AND (`+revokedRouteTarget+`))
			       OR r.id IS NULL)`,
			postgresID(key.OrganizationID), postgresID(work.ID(key.OperationID)), signedStepGeneration(uint64(key.TrustGeneration)),
		).Scan(&route, &digest, &generation, &terminal)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && terminal {
			return nil
		}
		if err != nil {
			return databaseError("could not read approved route deletion", err)
		}
		if !route.Valid || len(digest) != len(ready.PlanDigest) || generation < 1 {
			return errcode.ROUTE002
		}
		ready = ports.RouteCompletion{Organization: key.OrganizationID, Operation: key.OperationID, Route: route.Bytes,
			PlanDigest: work.Digest(digest), Generation: work.Generation(generation), Trust: key.TrustGeneration}
		evidence = &ready
		return nil
	})
	return evidence, err
}

func validRouteCompletion(installation work.ID, ref ports.RouteCompletion) bool {
	return installation != (work.ID{}) && ref.Organization != (work.ID{}) && ref.Operation != (ports.OperationID{}) &&
		ref.Route != (work.ID{}) && ref.PlanDigest != (work.Digest{}) && ref.Generation > 0 && ref.Generation <= math.MaxInt64 &&
		ref.Trust > 0 && ref.Trust <= math.MaxInt64
}

func (store *Store) FinalizeRoute(ctx context.Context, installation work.ID, ref ports.RouteCompletion) error {
	if store.role != API || !validRouteCompletion(installation, ref) {
		return errcode.ROUTE002
	}
	return store.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return finalizeRouteTx(ctx, tx, installation, ref)
	})
}

const routeWaitReleased = "route.wait-released"

// ReleaseRouteWait drops the approval binding of a route change whose operation
// failed before any executor took it. The API decides from the operation and
// step rows it can read; the worker only asks.
func (store *Store) ReleaseRouteWait(ctx context.Context, installation, organization work.ID, operation ports.OperationID) error {
	if store.role != API || installation == (work.ID{}) || organization == (work.ID{}) || operation == (ports.OperationID{}) {
		return errcode.ROUTE002
	}
	return store.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		org, op := postgresID(organization), postgresID(work.ID(operation))
		if err := sqlgen.New(tx).BindWorkerScope(ctx, sqlgen.BindWorkerScopeParams{OrgID: org, InstallationID: postgresID(installation)}); err != nil {
			return databaseError("could not bind route wait release", err)
		}
		_, err := tx.Exec(ctx, `WITH released AS (
			UPDATE routes r SET pending_operation_id=NULL,pending_change=NULL,pending_exposure_mode=NULL,
				pending_tunnel_id=NULL,pending_account_id=NULL,updated_at=statement_timestamp()
			FROM operations o
			WHERE (o.org_id,o.id)=(r.org_id,r.pending_operation_id) AND r.org_id=$1 AND o.id=$2
			  AND o.phase='Failed' AND o.failure_class=$3
			  AND NOT EXISTS (SELECT FROM operation_steps s WHERE (s.org_id,s.operation_id)=(o.org_id,o.id)
			    AND (s.attempt>0 OR s.lease_holder IS NOT NULL OR s.completed_at IS NOT NULL))
			RETURNING r.id,r.route_generation,o.actor_id)
			INSERT INTO audit_events (org_id,public_id,operation_id,subject_actor,request_id,action,result,safe_fields)
			SELECT $1,gen_random_uuid(),$2,actor_id,$2,$4,'allowed',
				jsonb_build_object('routeId',id::text,'generation',route_generation::bigint) FROM released`,
			org, op, model.FailureExecutorUnavailable, routeWaitReleased)
		return databaseError("could not release unstarted route work", err)
	})
}

func finalizeRouteTx(ctx context.Context, tx pgx.Tx, installation work.ID, ref ports.RouteCompletion) error {
	org, op := postgresID(ref.Organization), postgresID(work.ID(ref.Operation))
	q := sqlgen.New(tx)
	if err := q.BindWorkerScope(ctx, sqlgen.BindWorkerScopeParams{OrgID: org, InstallationID: postgresID(installation)}); err != nil {
		return databaseError("could not bind route finalization", err)
	}
	if err := q.ShareTrustLock(ctx, postgresID(installation)); err != nil {
		return databaseError("could not lock route finalization trust", err)
	}
	action, field, err := approvedRouteCompletionField(ctx, tx, ref)
	if err != nil {
		return err
	}
	if field == "routeExecution" {
		if err := lockNodeRevocation(ctx, tx, ref.Organization, true); err != nil {
			return err
		}
	}
	actor, err := lockApprovedRouteCompletion(ctx, tx, installation, ref, action, field)
	if err != nil {
		return err
	}
	replayed, err := routeFinalizationRecorded(ctx, tx, ref)
	if err != nil || replayed {
		return err
	}
	if field != "routeExecution" {
		if err := checkRouteNetworkCompletion(ctx, tx, ref); err != nil {
			return err
		}
	}
	var manualCleanup bool
	switch field {
	case "routeExecution", "routeCleanup":
		manualCleanup, err = deleteApprovedRoute(ctx, tx, ref, field == "routeExecution")
	case "routeTransition":
		err = promoteApprovedRoute(ctx, tx, ref)
	case "routeDNSChange":
		err = promoteManualDNS(ctx, tx, ref)
	}
	if err != nil {
		return err
	}
	return recordRouteFinalization(ctx, tx, org, op, actor, ref, manualCleanup)
}

func lockApprovedRouteCompletion(ctx context.Context, tx pgx.Tx, installation work.ID, ref ports.RouteCompletion,
	action, inputField string) (pgtype.UUID, error) {
	var actor pgtype.UUID
	err := tx.QueryRow(ctx, `SELECT o.actor_id FROM operations o
		JOIN change_plans p ON (p.org_id,p.id,p.plan_digest)=(o.org_id,o.plan_id,o.plan_digest)
		JOIN organizations org ON org.id=o.org_id
		JOIN installations i ON i.id=org.installation_id
		WHERE o.org_id=$1 AND o.id=$2 AND o.subject_id=$3 AND o.plan_digest=$4 AND i.id=$5
		  AND o.trust_generation=$6 AND i.trust_generation=$6 AND NOT i.restore_locked AND NOT i.upgrade_failed_locked
		  AND i.issuance_lock_reason IS DISTINCT FROM 'cp-history-regressed'
  AND NOT EXISTS (SELECT FROM recovery_states recovery WHERE recovery.stage<>'unlocked')
		  AND o.action=$7 AND p.action=o.action AND p.subject_id=o.subject_id AND p.phase='Applied'
		  AND (p.typed_input->($8::text))->>'generation'=$9::bigint::text
		  AND o.cancel_requested_at IS NULL AND o.phase IN ('Queued','Prepare','Succeeded')
		FOR UPDATE OF o`, postgresID(ref.Organization), postgresID(work.ID(ref.Operation)), postgresID(ref.Route), ref.PlanDigest[:],
		postgresID(installation), signedStepGeneration(uint64(ref.Trust)), action, inputField, signedStepGeneration(uint64(ref.Generation))).Scan(&actor)
	if errors.Is(err, pgx.ErrNoRows) {
		return pgtype.UUID{}, errcode.ROUTE002
	}
	return actor, databaseError("could not lock approved route operation", err)
}

func routeFinalizationRecorded(ctx context.Context, tx pgx.Tx, ref ports.RouteCompletion) (bool, error) {
	var recorded bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM audit_events WHERE org_id=$1 AND operation_id=$2 AND action=$3
		AND safe_fields->>'routeId'=$4 AND safe_fields->>'generation'=$5::bigint::text AND safe_fields->>'planDigest'=$6)`,
		postgresID(ref.Organization), postgresID(work.ID(ref.Operation)), routeFinalized, ref.Route.String(),
		signedStepGeneration(uint64(ref.Generation)), hex.EncodeToString(ref.PlanDigest[:])).Scan(&recorded)
	return recorded, databaseError("could not read route finalization audit", err)
}

// Signed work can have reached the node even when its receipt was lost. Route
// history covers edge routes and Kubernetes Gateway routes (D-029 supplement).
const signedEdgeRouteHistory = `
	FROM step_signing_intents i JOIN signed_envelopes e USING (org_id,operation_id,step_no,sequence_no)
	WHERE (i.org_id,i.resource_id)=(r.org_id,r.id) AND i.role IN ('edge','cluster-connector') AND i.authorized_action='ApplyRoute'
`

const revokedRouteTarget = `coalesce((SELECT bool_and(EXISTS (
	SELECT FROM targets t WHERE (t.org_id,t.id)=(i.org_id,i.target_id) AND (` + retiredTarget + `)
))` + signedEdgeRouteHistory + `AND i.resource_generation<r.route_generation), false)`

const revokedCandidateRouteTarget = `coalesce((SELECT bool_and(EXISTS (
	SELECT FROM targets t WHERE (t.org_id,t.id)=(i.org_id,i.target_id) AND (` + retiredTarget + `)
))` + signedEdgeRouteHistory + `
	AND (i.operation_id,i.resource_generation,i.step_no)=(r.pending_operation_id,r.route_generation,2)), false)`

func deleteApprovedRoute(ctx context.Context, tx pgx.Tx, ref ports.RouteCompletion, direct bool) (bool, error) {
	org, op, route := postgresID(ref.Organization), postgresID(work.ID(ref.Operation)), postgresID(ref.Route)
	var ready, manualCleanup bool
	err := tx.QueryRow(ctx, `SELECT
		    r.tls_termination IS NULL AND r.observed_generation=r.route_generation AND s.completed_at IS NOT NULL,
		    $5::boolean AND (`+revokedRouteTarget+`)
		FROM routes r LEFT JOIN operation_steps s
		ON (s.org_id,s.operation_id,s.step_no)=(r.org_id,r.pending_operation_id,1)
		WHERE r.org_id=$1 AND r.id=$2 AND r.pending_operation_id=$3 AND r.pending_change='delete'
		 AND (NOT $5 OR (r.exposure_mode='edge' AND r.dns_mode='manual'))
		 AND NOT EXISTS (SELECT FROM dns_records d WHERE d.org_id=r.org_id AND d.route_id=r.id)
		 AND r.route_generation=$4 FOR UPDATE OF r`,
		org, route, op, signedStepGeneration(uint64(ref.Generation)), direct).Scan(&ready, &manualCleanup)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, errcode.ROUTE002
	}
	if err != nil {
		return false, databaseError("could not read route deletion evidence", err)
	}
	if !ready && !manualCleanup {
		return false, errcode.ROUTE002
	}
	for _, query := range []string{
		"DELETE FROM route_groups WHERE org_id=$1 AND route_id=$2",
		"DELETE FROM host_reservations WHERE org_id=$1 AND route_id=$2",
		"DELETE FROM routes WHERE org_id=$1 AND id=$2",
	} {
		if _, err := tx.Exec(ctx, query, org, route); err != nil {
			return false, databaseError("could not finalize approved route deletion", err)
		}
	}
	return !ready && manualCleanup, nil
}

func recordRouteFinalization(ctx context.Context, tx pgx.Tx, org, op, actor pgtype.UUID, ref ports.RouteCompletion, manualCleanup bool) error {
	_, err := tx.Exec(ctx, `INSERT INTO audit_events (org_id,public_id,operation_id,subject_actor,request_id,action,result,safe_fields)
		VALUES ($1,gen_random_uuid(),$2,$3,$2,$4,'allowed',jsonb_build_object('routeId',$5::text,'generation',$6::bigint,'planDigest',$7::text,'nodeCleanupRequired',$8::boolean))`,
		org, op, actor, routeFinalized, ref.Route.String(), signedStepGeneration(uint64(ref.Generation)), hex.EncodeToString(ref.PlanDigest[:]), manualCleanup)
	return databaseError("could not append route finalization audit", err)
}

func (store *Store) FinishFinalizedRoute(ctx context.Context, key ports.StepKey, ref ports.RouteCompletion) error {
	if !validRouteCompletion(store.installation, ref) || key.OrganizationID != ref.Organization || key.OperationID != ref.Operation || key.TrustGeneration != ref.Trust {
		return errcode.ROUTE002
	}
	return store.inWorkerTx(ctx, key.OrganizationID, func(tx pgx.Tx, q *sqlgen.Queries) error {
		state, err := store.lockOperation(ctx, q, key)
		if err != nil {
			return err
		}
		if state.Phase == sqlgen.OperationPhaseSucceeded {
			return nil
		}
		if err := runnableOperation(state); err != nil {
			return err
		}
		var done bool
		err = tx.QueryRow(ctx, `SELECT EXISTS(
			SELECT FROM operations o WHERE o.org_id=$1 AND o.id=$2 AND o.subject_id=$3 AND o.plan_digest=$4
			  AND ((o.action='planRouteDelete' AND NOT EXISTS (SELECT FROM routes WHERE org_id=o.org_id AND id=o.subject_id))
			    OR (o.action='planRouteSet' AND EXISTS (SELECT FROM routes r JOIN domain_events e
				  ON (e.org_id,e.project_id,e.environment_id)=(r.org_id,r.project_id,r.environment_id)
				  WHERE (r.org_id,r.id)=(o.org_id,o.subject_id) AND e.event_type=$6 AND e.source=$7
				    AND e.payload->>'phase'='done' AND e.payload->>'planDigest'=encode(o.plan_digest,'hex')
				    AND ((e.payload->>'kind'='exposure-change' AND r.exposure_mode=e.payload->>'to')
				      OR (e.payload->>'kind'='dns-change' AND r.dns_mode='manual'))
				    AND r.route_generation=$5 AND r.pending_operation_id IS NULL))))`,
			postgresID(ref.Organization), postgresID(work.ID(ref.Operation)), postgresID(ref.Route), ref.PlanDigest[:],
			signedStepGeneration(uint64(ref.Generation)), routeNetworkEvent, routeEventSource(ref.Operation)).Scan(&done)
		if err != nil {
			return databaseError("could not verify finalized route", err)
		}
		if !done {
			return errcode.ROUTE002
		}
		return settleStep(ctx, q, key, sqlgen.OperationPhaseSucceeded, "")
	})
}

func approvedRouteCompletionField(ctx context.Context, tx pgx.Tx, ref ports.RouteCompletion) (string, string, error) {
	var action, field string
	err := tx.QueryRow(ctx, `SELECT o.action,CASE
		WHEN o.action='planRouteSet' AND p.typed_input ? 'routeTransition' THEN 'routeTransition'
		WHEN o.action='planRouteSet' AND p.typed_input ? 'routeDNSChange' THEN 'routeDNSChange'
		WHEN o.action='planRouteDelete' AND p.typed_input ? 'routeCleanup' THEN 'routeCleanup'
		WHEN o.action='planRouteDelete' AND p.typed_input ? 'routeExecution' THEN 'routeExecution' ELSE '' END
		FROM operations o JOIN change_plans p ON (p.org_id,p.id,p.plan_digest)=(o.org_id,o.plan_id,o.plan_digest)
		WHERE o.org_id=$1 AND o.id=$2 AND o.subject_id=$3 AND o.plan_digest=$4`,
		postgresID(ref.Organization), postgresID(work.ID(ref.Operation)), postgresID(ref.Route), ref.PlanDigest[:]).Scan(&action, &field)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && field == "" {
		return "", "", errcode.ROUTE002
	}
	return action, field, databaseError("could not identify approved route completion", err)
}

func checkRouteNetworkCompletion(ctx context.Context, tx pgx.Tx, ref ports.RouteCompletion) error {
	var ready bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT FROM routes r JOIN operations o ON (r.org_id,r.pending_operation_id,r.id)=(o.org_id,o.id,o.subject_id)
		JOIN operation_steps s ON (s.org_id,s.operation_id)=(o.org_id,o.id)
		JOIN domain_events e ON (e.org_id,e.project_id,e.environment_id)=(r.org_id,r.project_id,r.environment_id)
		WHERE r.org_id=$1 AND r.id=$2 AND o.id=$3 AND r.route_generation=$4 AND r.observed_generation=r.route_generation
		  AND s.step_no=1 AND s.completed_at IS NOT NULL AND e.event_type=$5 AND e.source=$6
		  AND e.payload->>'phase'='done' AND e.payload->>'planDigest'=encode(o.plan_digest,'hex')
		  AND e.payload->>'generation'=r.route_generation::text AND e.payload->>'routeId'=r.id::text
		  AND e.payload->>'to'=coalesce(r.pending_exposure_mode,'') AND e.payload->>'kind'=r.pending_change)`,
		postgresID(ref.Organization), postgresID(ref.Route), postgresID(work.ID(ref.Operation)),
		signedStepGeneration(uint64(ref.Generation)), routeNetworkEvent, routeEventSource(ref.Operation)).Scan(&ready)
	if err != nil {
		return databaseError("could not check finalized route network evidence", err)
	}
	if !ready {
		return errcode.ROUTE002
	}
	return nil
}

func promoteApprovedRoute(ctx context.Context, tx pgx.Tx, ref ports.RouteCompletion) error {
	result, err := tx.Exec(ctx, `UPDATE routes r SET exposure_mode=r.pending_exposure_mode, tunnel_id=r.pending_tunnel_id,
		account_id=r.pending_account_id, tls_termination=CASE r.pending_exposure_mode WHEN 'edge' THEN 'edge' ELSE 'cloudflare' END,
		certificate_expires_at=NULL, pending_operation_id=NULL, pending_change=NULL,
		pending_exposure_mode=NULL,pending_tunnel_id=NULL,pending_account_id=NULL,
		approved_origin_addresses=CASE WHEN r.pending_exposure_mode='edge' AND r.dns_mode='managed'
		  THEN ARRAY(SELECT d.desired_value::inet FROM dns_records d WHERE d.org_id=r.org_id AND d.route_id=r.id
		    AND d.account_id=r.pending_account_id AND d.phase='Verified' AND d.record_type IN ('A','AAAA') ORDER BY d.remote_record_id)
		  ELSE ARRAY[]::inet[] END
		WHERE r.org_id=$1 AND r.id=$2 AND r.pending_operation_id=$3 AND r.pending_change='exposure-change'
		  AND r.route_generation=$4 AND r.observed_generation=r.route_generation`,
		postgresID(ref.Organization), postgresID(ref.Route), postgresID(work.ID(ref.Operation)), signedStepGeneration(uint64(ref.Generation)))
	if err != nil {
		return databaseError("could not finalize approved route exposure", err)
	}
	if result.RowsAffected() != 1 {
		return errcode.ROUTE002
	}
	return nil
}

func promoteManualDNS(ctx context.Context, tx pgx.Tx, ref ports.RouteCompletion) error {
	result, err := tx.Exec(ctx, `UPDATE routes r SET dns_mode='manual', pending_operation_id=NULL,pending_change=NULL,
		account_id=CASE WHEN r.exposure_mode='tunnel' THEN r.account_id END,approved_origin_addresses=ARRAY[]::inet[]
		WHERE r.org_id=$1 AND r.id=$2 AND r.pending_operation_id=$3 AND r.pending_change='dns-change'
		  AND r.dns_mode='managed' AND r.route_generation=$4 AND r.observed_generation=r.route_generation
		  AND NOT EXISTS (SELECT FROM dns_records d WHERE d.org_id=r.org_id AND d.route_id=r.id)`,
		postgresID(ref.Organization), postgresID(ref.Route), postgresID(work.ID(ref.Operation)), signedStepGeneration(uint64(ref.Generation)))
	if err != nil {
		return databaseError("could not finalize manual DNS", err)
	}
	if result.RowsAffected() != 1 {
		return errcode.ROUTE002
	}
	return nil
}

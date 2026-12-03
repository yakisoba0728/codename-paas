package postgres

import (
	"context"
	"errors"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func settleRouteNetworkPhase(ctx context.Context, tx pgx.Tx, q *sqlgen.Queries, fence ports.LeaseFence,
	approved ports.RouteNetworkWork, next ports.RouteNetworkProgress) error {
	outcome := runtime.OutcomeObserved
	switch next.Phase {
	case "done":
		if err := persistRouteNetworkObservation(ctx, tx, approved, next.Records); err != nil {
			return err
		}
	case "held":
		outcome = runtime.OutcomeUnknown
	case "failed":
		outcome = runtime.OutcomeRejected
	case "prepare", "switch-dns", "verify", "restore-dns", "retire":
		return deferRouteNetwork(ctx, q, fence)
	default:
		return errcode.ROUTE002
	}
	if err := finishStep(ctx, q, fence, ports.StepReceipt{WorkDigest: fence.WorkDigest,
		Result: runtime.Receipt{Outcome: outcome}}, false); err != nil {
		return err
	}
	ref := approved.Completion
	_, err := tx.Exec(ctx, `INSERT INTO audit_events (org_id,public_id,operation_id,request_id,action,result,safe_fields)
		VALUES ($1,gen_random_uuid(),$2,$2,'route.network-result',$3,jsonb_build_object('generation',$4::bigint,'routeId',$5::text,'phase',$6::text))`,
		postgresID(ref.Organization), postgresID(work.ID(ref.Operation)), auditResultForRoute(outcome),
		signedStepGeneration(uint64(ref.Generation)), ref.Route.String(), next.Phase)
	return databaseError("could not record terminal route network audit", err)
}

func auditResultForRoute(outcome runtime.Outcome) string {
	if outcome == runtime.OutcomeObserved {
		return "allowed"
	}
	return "denied"
}

func deferRouteNetwork(ctx context.Context, q *sqlgen.Queries, fence ports.LeaseFence) error {
	count, err := q.FinishStep(ctx, sqlgen.FinishStepParams{
		OrgID: postgresID(fence.Key.OrganizationID), OperationID: postgresID(work.ID(fence.Key.OperationID)),
		StepNo: signedStepNumber(uint32(fence.Key.Step)), HolderID: postgresID(fence.Key.HolderID),
		Fence: signedStepGeneration(uint64(fence.Token)), Attempt: signedStepNumber(fence.Attempt), Digest: fence.WorkDigest[:],
		ExpiresAt: pgtype.Timestamptz{Time: fence.ExpiresAt, Valid: true},
	})
	if err != nil {
		return databaseError("could not release pending route lease", err)
	}
	if count != 1 {
		return ErrFenceLost
	}
	return nil
}

func persistRouteNetworkObservation(ctx context.Context, tx pgx.Tx, approved ports.RouteNetworkWork, records []ports.RouteDNSRecord) error {
	if err := replaceDNSObservations(ctx, tx, approved, records); err != nil {
		return err
	}
	ref := approved.Completion
	count, err := tx.Exec(ctx, `UPDATE routes SET observed_generation=route_generation,last_probe_at=clock_timestamp(),
		tls_termination=CASE WHEN $5 THEN NULL ELSE tls_termination END
		WHERE org_id=$1 AND pending_operation_id=$2 AND id=$3 AND route_generation=$4
		  AND pending_change IN ('delete','exposure-change','dns-change')`,
		postgresID(ref.Organization), postgresID(work.ID(ref.Operation)), postgresID(ref.Route),
		signedStepGeneration(uint64(ref.Generation)), approved.Delete)
	if err != nil {
		return databaseError("could not update route network observation", err)
	}
	if count.RowsAffected() != 1 {
		return ErrFenceLost
	}
	return nil
}

func replaceDNSObservations(ctx context.Context, tx pgx.Tx, w ports.RouteNetworkWork, records []ports.RouteDNSRecord) error {
	if !w.Managed {
		if len(records) != 0 {
			return errcode.DNS001
		}
		return nil
	}
	if !sameApprovedDNS(w.Input.After, records) {
		return errcode.DNS001
	}
	ref := w.Completion
	org, route, account := postgresID(ref.Organization), postgresID(ref.Route), postgresID(w.Account)
	_, err := tx.Exec(ctx, `DELETE FROM dns_records WHERE org_id=$1 AND route_id=$2 AND account_id=$3`, org, route, account)
	if err != nil {
		return databaseError("could not retire prior route DNS observations", err)
	}
	var installation pgtype.UUID
	if err := tx.QueryRow(ctx, "SELECT codename.local_installation()").Scan(&installation); err != nil {
		return databaseError("could not resolve route installation", err)
	}
	if !installation.Valid {
		return ErrTenantScope
	}
	marker := "codename:" + work.ID(installation.Bytes).String()[:8] + ":" + ref.Route.String()
	for _, record := range records {
		_, err := tx.Exec(ctx, `INSERT INTO dns_records (org_id,route_id,account_id,zone_id,remote_record_id,record_type,owner_mark,
			desired_value,phase,observed_value,propagation_started_at,observed_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'Verified',$8,clock_timestamp(),clock_timestamp())`,
			org, route, account, w.Input.Zone, string(record.RemoteRef), record.Type, marker, record.Value)
		if err != nil {
			return databaseError("could not record verified route DNS", err)
		}
	}
	return nil
}

func sameApprovedDNS(expected, actual []ports.RouteDNSRecord) bool {
	if len(expected) != len(actual) || len(actual) > 16 {
		return false
	}
	wanted := make(map[ports.RouteDNSRecord]bool, len(expected))
	for _, item := range expected {
		item.RemoteRef = ""
		wanted[item] = true
	}
	seen := make(map[ports.ProviderRecordRef]bool, len(actual))
	for _, item := range actual {
		if item.RemoteRef == "" || seen[item.RemoteRef] {
			return false
		}
		seen[item.RemoteRef] = true
		item.RemoteRef = ""
		if !wanted[item] {
			return false
		}
		delete(wanted, item)
	}
	return true
}

func (store *Store) ReadyRouteNetworkCompletion(ctx context.Context, key ports.StepKey) (*ports.RouteCompletion, error) {
	var result *ports.RouteCompletion
	err := store.inWorkerTx(ctx, key.OrganizationID, func(tx pgx.Tx, _ *sqlgen.Queries) error {
		var route pgtype.UUID
		var generation int64
		var digest []byte
		err := tx.QueryRow(ctx, `SELECT o.subject_id,o.plan_digest,(e.payload->>'generation')::bigint
			FROM operations o JOIN operation_steps s ON (s.org_id,s.operation_id)=(o.org_id,o.id)
			JOIN domain_events e ON (e.org_id,e.project_id,e.environment_id)=(o.org_id,o.project_id,o.environment_id)
			WHERE o.org_id=$1 AND o.id=$2 AND o.trust_generation=$3 AND o.finished_at IS NULL
			  AND o.cancel_requested_at IS NULL AND o.phase NOT IN ('Held','Cancelling')
			  AND s.step_no=1 AND s.completed_at IS NOT NULL AND e.event_type=$4 AND e.source=$5
			  AND e.payload->>'phase'='done' AND e.payload->>'planDigest'=encode(o.plan_digest,'hex')
			  AND e.payload->>'routeId'=o.subject_id::text
			ORDER BY e.occurred_at DESC LIMIT 1`,
			postgresID(key.OrganizationID), postgresID(work.ID(key.OperationID)), signedStepGeneration(uint64(key.TrustGeneration)),
			routeNetworkEvent, routeEventSource(key.OperationID)).Scan(&route, &digest, &generation)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return databaseError("could not read route network completion", err)
		}
		if generation < 1 || len(digest) != len(work.Digest{}) || !route.Valid {
			return errcode.ROUTE002
		}
		result = &ports.RouteCompletion{Organization: key.OrganizationID, Operation: key.OperationID, Route: route.Bytes,
			Generation: work.Generation(generation), Trust: key.TrustGeneration, PlanDigest: work.Digest(digest)}
		return nil
	})
	return result, err
}

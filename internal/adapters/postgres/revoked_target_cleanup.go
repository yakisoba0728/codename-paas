package postgres

import (
	"context"
	"time"

	"github.com/codename-dev/codename/internal/domain/releases"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

const retiredTarget = `
EXISTS (SELECT FROM agents a WHERE (a.org_id,a.target_id)=(t.org_id,t.id) AND a.revoked_at IS NOT NULL)
AND NOT EXISTS (SELECT FROM agents a WHERE (a.org_id,a.target_id)=(t.org_id,t.id) AND a.revoked_at IS NULL)
`

// SettleRevokedRetirement is available only for the current approved retirement
// command. A previously bound receipt still requires the normal resolution path.
func (store *Store) SettleRevokedRetirement(ctx context.Context, scope model.TenantScope, app work.ID,
	key ports.StepKey, token releases.Token) (bool, error) {
	handled := false
	err := store.updateRollout(ctx, scope, app, func(db *tenantTx, state *releases.State) error {
		run := state.Run
		if !canSettleRevokedRetirement(run, token) {
			return nil
		}
		operation, err := store.lockOperation(ctx, db.queries, key)
		if err != nil {
			return err
		}
		if err := runnableOperation(operation); err != nil {
			return err
		}
		if err := lockNodeRevocation(ctx, db.raw, key.OrganizationID, true); err != nil {
			return err
		}
		var revoked bool
		target := postgresID(token.Target.TargetID)
		err = db.raw.QueryRow(ctx, `SELECT EXISTS (
			SELECT FROM targets t WHERE (t.org_id,t.id)=($1,$2) AND (`+retiredTarget+`)
		)`, db.org(), target).Scan(&revoked)
		if err != nil || !revoked {
			return databaseError("could not verify revoked retirement target", err)
		}
		// For Kubernetes, Retire follows Drain and records the cleanup once.
		if token.Target.Kind == work.RuntimeDocker || token.Phase == releases.Retire {
			if err := db.retireAssignment(ctx, app, key, run.Current.PlacementID, token.Target.TargetID); err != nil {
				return err
			}
		}
		handled = true
		if err := state.Record(releases.Result{Token: token, Effect: releases.Succeeded, ObservedAt: time.Now().UTC()}); err != nil {
			return err
		}
		return enqueueNextRollout(ctx, db, state, key)
	})
	return handled, err
}

func canSettleRevokedRetirement(run *releases.Run, token releases.Token) bool {
	if token.Phase != releases.Drain && token.Phase != releases.Retire {
		return false
	}
	return run != nil && run.Current != nil && run.Current.Token == token && run.Current.Receipt == nil &&
		run.Current.Retiring.ID != (work.ID{})
}

func (db *tenantTx) retireAssignment(ctx context.Context, app work.ID, key ports.StepKey, placement, target work.ID) error {
	_, err := db.raw.Exec(ctx, `
WITH retired AS (
    UPDATE assignments SET retired_at=statement_timestamp()
    WHERE (org_id,application_id,placement_id,target_id)=($1,$2,$3,$4) AND retired_at IS NULL
    RETURNING org_id,target_id,reservation_id
), released AS (
    UPDATE runtime_reservations r SET released_at=statement_timestamp()
    FROM retired a WHERE (a.org_id,a.target_id,a.reservation_id)=(r.org_id,r.target_id,r.id) AND r.released_at IS NULL
)
INSERT INTO audit_events (org_id,public_id,request_id,operation_id,action,result,safe_fields)
VALUES ($1,gen_random_uuid(),$5,$5,'node.retirement.control-plane-only','allowed',
        jsonb_build_object('placementId',$3::uuid,'targetId',$4::uuid,'nodeCleanupRequired',true))`,
		db.org(), postgresID(app), postgresID(placement), postgresID(target), postgresID(work.ID(key.OperationID)))
	return databaseError("could not record control-plane retirement", err)
}

// RetireRevokedRoutePath confirms the same approved network operation and
// parent lease used for provider cleanup, and leaves provider cleanup to its normal stage.
func (store *Store) RetireRevokedRoutePath(ctx context.Context, parent ports.LeaseFence, approved ports.RouteNetworkWork,
	step work.StepNumber) (bool, error) {
	retired := false
	err := store.inWorkerRouteNetworkTx(ctx, parent, approved, func(tx pgx.Tx, _ *sqlgen.Queries) error {
		org := approved.Completion.Organization
		if err := lockNodeRevocation(ctx, tx, org, true); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `SELECT EXISTS (
			SELECT FROM routes r
			WHERE (r.org_id,r.id,r.pending_operation_id,r.route_generation)=($1,$2,$3,$4)
			  AND (r.pending_change='delete' AND $5=2 OR r.pending_change='exposure-change' AND $5 IN (3,4))
			  AND CASE WHEN $5=4 THEN (`+revokedCandidateRouteTarget+`) ELSE (`+revokedRouteTarget+`) END
		)`, postgresID(org), postgresID(approved.Completion.Route), postgresID(work.ID(approved.Completion.Operation)),
			signedStepGeneration(uint64(approved.Completion.Generation)), signedStepNumber(uint32(step))).Scan(&retired)
		if err != nil || !retired {
			return databaseError("could not verify revoked route target", err)
		}
		_, err = tx.Exec(ctx, `INSERT INTO audit_events (org_id,public_id,request_id,operation_id,action,result,safe_fields)
VALUES ($1,gen_random_uuid(),$2,$2,'route.retirement.control-plane-only','allowed',
        jsonb_build_object('routeId',$3::uuid,'nodeCleanupRequired',true))`,
			postgresID(org), postgresID(work.ID(parent.Key.OperationID)), postgresID(approved.Completion.Route))
		return databaseError("could not record control-plane route retirement", err)
	})
	return retired, err
}

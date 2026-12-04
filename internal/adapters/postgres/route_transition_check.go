package postgres

import (
	"context"
	"errors"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type RouteTransitionHistory struct {
	Trust             work.Generation
	Target            work.ID
	Latest            SignedRouteShift
	HasLatest         bool
	Adopted           bool
	PreviousOperation work.ID
	PreviousFence     uint64
	UsedBy            SignedRouteShift
}

func (store *Store) CheckRouteTransition(ctx context.Context, request ports.RouteTransitionCheck,
	check func(*SigningStepTx, RouteTransitionHistory) error,
) error {
	if store.role != Signer || request.Route == (work.ID{}) || request.Generation == 0 {
		return errcode.RUN002
	}
	scope := request.Scope
	return store.inTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := sqlgen.New(tx).BindWorkerScope(ctx, sqlgen.BindWorkerScopeParams{
			OrgID: postgresID(scope.OrganizationID), InstallationID: postgresID(scope.InstallationID),
		}); err != nil {
			return err
		}
		reader := &SigningStepTx{tx: tx, installation: scope.InstallationID, key: ports.StepKey{OrganizationID: scope.OrganizationID}}
		history, err := reader.routeTransitionHistory(ctx, request)
		if err != nil {
			return err
		}
		return check(reader, history)
	})
}

func (tx *SigningStepTx) routeTransitionHistory(ctx context.Context, req ports.RouteTransitionCheck) (RouteTransitionHistory, error) {
	var history RouteTransitionHistory
	var trust int64
	var unissued bool
	var target pgtype.UUID
	scope := req.Scope
	err := tx.tx.QueryRow(ctx, `
SELECT i.trust_generation, (SELECT edge_target.id `+dockerGroupEdgeTargets+`), EXISTS (
    SELECT FROM step_signing_intents pending
    WHERE (pending.org_id,pending.resource_id)=(r.org_id,r.id)
      AND pending.role='edge' AND pending.authorized_action='ApplyRoute' AND pending.expires_at>statement_timestamp()
      AND NOT EXISTS (SELECT FROM signed_envelopes signed
        WHERE (signed.org_id,signed.operation_id,signed.step_no,signed.sequence_no)=
              (pending.org_id,pending.operation_id,pending.step_no,pending.sequence_no))
)
FROM routes r
JOIN organizations org ON org.id=r.org_id
JOIN installations i ON i.id=org.installation_id
JOIN placement_groups g ON (g.org_id,g.id)=(r.org_id,r.selected_group_id)
WHERE (i.id,r.org_id,r.project_id,r.environment_id,r.id,r.route_generation)=($1,$2,$3,$4,$5,$6)`,
		postgresID(scope.InstallationID), postgresID(scope.OrganizationID), postgresID(scope.ProjectID),
		postgresID(scope.EnvironmentID), postgresID(req.Route), signedStepGeneration(uint64(req.Generation))).Scan(&trust, &target, &unissued)
	if err != nil {
		return history, rowError("could not verify the route generation before changing it", err)
	}
	if unissued {
		return history, errcode.RUN002
	}
	history.Trust, history.Target = work.Generation(unsignedCounter(trust)), target.Bytes
	history.Latest, history.HasLatest, err = tx.routeReceipt(ctx, req.Route, "")
	if err != nil {
		return history, err
	}
	var adoption, previous pgtype.UUID
	var fence int64
	err = tx.tx.QueryRow(ctx, `SELECT adoption_operation_id,previous_operation_id,previous_fence
FROM transition_adoptions
WHERE (org_id,resource_id)=($1,$2)
ORDER BY adopted_at DESC,adoption_operation_id LIMIT 1`,
		postgresID(scope.OrganizationID), postgresID(req.Route)).Scan(&adoption, &previous, &fence)
	if errors.Is(err, pgx.ErrNoRows) {
		return history, nil
	}
	if err != nil {
		return history, databaseError("could not read the route adoption history", err)
	}
	history.Adopted, history.PreviousOperation, history.PreviousFence = true, previous.Bytes, unsignedCounter(fence)
	history.UsedBy, _, err = tx.routeReceipt(ctx, req.Route, `AND EXISTS (
    SELECT FROM transition_adoption_uses u
    WHERE (u.org_id,u.operation_id,u.step_no,u.sequence_no,u.adoption_operation_id)
          =(i.org_id,i.operation_id,i.step_no,i.sequence_no,$3))`, adoption)
	return history, err
}

// API writers take route row locks before this advisory lock. Signers take
// the advisory lock without locking the row, then read the current generation.
// The key follows the route even when its edge target changes.
func lockRouteGeneration(ctx context.Context, tx pgx.Tx, organization, route work.ID) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('codename/route-generation/' || $1::text,0))`,
		organization.String()+"/"+route.String())
	return databaseError("could not lock the route generation", err)
}

func (s EdgeConfiguration) checkRouteSet(ctx context.Context, db *tenantTx, target work.ID, generation int64,
	profileChange, direct bool,
) error {
	var check ports.RouteTransitionChecker
	if profileChange || direct {
		check = s.RouteTransition
	}
	return checkRouteChange(ctx, db, target, generation, profileChange, check)
}

// The signer IPC reads committed evidence without taking the API's locks.
func checkRouteChange(ctx context.Context, db *tenantTx, target work.ID, generation int64, profileChange bool,
	check ports.RouteTransitionChecker,
) error {
	scope := db.session.scope.Ref()
	var edge pgtype.UUID
	err := db.raw.QueryRow(ctx, `SELECT (SELECT edge_target.id `+dockerGroupEdgeTargets+`)
FROM routes r JOIN placement_groups g ON (g.org_id,g.id)=(r.org_id,r.selected_group_id)
WHERE (r.org_id,r.project_id,r.environment_id,r.id,r.route_generation)=($1,$2,$3,$4,$5) FOR UPDATE OF r`,
		db.org(), postgresID(scope.ProjectID), postgresID(scope.EnvironmentID), postgresID(target), generation).Scan(&edge)
	if errors.Is(err, pgx.ErrNoRows) {
		return errcode.PLAN003
	}
	if err != nil {
		return databaseError("could not lock the route row", err)
	}
	if err := lockRouteGeneration(ctx, db.raw, scope.OrganizationID, target); err != nil {
		return err
	}
	if edge.Valid {
		if err := lockTransitionResource(ctx, db.raw, scope.OrganizationID, edge.Bytes, target); err != nil {
			return err
		}
	}
	if check != nil {
		return check(ctx, ports.RouteTransitionCheck{Scope: scope, Route: target,
			Generation: work.Generation(unsignedCounter(generation)), ProfileChange: profileChange})
	}
	if !profileChange {
		return nil
	}
	var adopted bool
	err = db.raw.QueryRow(ctx, `SELECT EXISTS (SELECT FROM transition_adoptions WHERE (org_id,resource_id)=($1,$2))`,
		db.org(), postgresID(target)).Scan(&adopted)
	if err != nil {
		return databaseError("could not check the route adoption", err)
	}
	if adopted {
		return errcode.RUN002
	}
	return nil
}

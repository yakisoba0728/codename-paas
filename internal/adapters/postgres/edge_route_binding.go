package postgres

import (
	"context"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

func (tx *AgentTx) ConfirmEdgeRouteBinding(ctx context.Context, session work.ID, capable bool) error {
	result, err := tx.tx.Exec(ctx, `
UPDATE agent_progress_checkpoints SET edge_route_binding_capable=$4
WHERE (org_id, agent_id, active_session_id)=($1,$2,$3)`,
		postgresID(tx.scope.Org), postgresID(tx.scope.Agent), postgresID(session), capable)
	if err != nil {
		return databaseError("could not confirm route binding capability", err)
	}
	if result.RowsAffected() != 1 {
		return errcode.AGENT003
	}
	return nil
}

func (store *Store) EdgeRouteBinding(ctx context.Context, key ports.StepKey, route DockerRouteShift) (bool, error) {
	var capable bool
	err := store.inWorkerTx(ctx, key.OrganizationID, func(tx pgx.Tx, _ *sqlgen.Queries) error {
		var err error
		capable, err = edgeRouteBinding(ctx, tx, key, route)
		return err
	})
	return capable, err
}

func (tx *SigningStepTx) EdgeRouteBinding(ctx context.Context, route DockerRouteShift) (bool, error) {
	return edgeRouteBinding(ctx, tx.tx, tx.key, route)
}

func edgeRouteBinding(ctx context.Context, tx pgx.Tx, key ports.StepKey, route DockerRouteShift) (bool, error) {
	var capable bool
	err := tx.QueryRow(ctx, `
SELECT EXISTS (
	SELECT FROM agent_progress_checkpoints cp
	JOIN agents a ON (a.org_id,a.id,a.enrollment_generation,a.trust_generation) =
		(cp.org_id,cp.agent_id,cp.enrollment_generation,cp.trust_generation)
	WHERE (cp.org_id,cp.agent_id,a.target_id,cp.enrollment_generation,cp.trust_generation)=($1,$2,$3,$4,$5)
	  AND cp.edge_route_binding_capable AND a.revoked_at IS NULL
)`, postgresID(key.OrganizationID), postgresID(route.Agent), postgresID(route.Target),
		signedStepGeneration(route.Enrollment), signedStepGeneration(uint64(key.TrustGeneration))).Scan(&capable)
	return capable, databaseError("could not read route binding capability", err)
}

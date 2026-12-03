package postgres

import (
	"context"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/jackc/pgx/v5/pgtype"
)

type dockerRouteShift struct{ route, placement pgtype.UUID }

func (db *tenantTx) dockerRouteShifts(ctx context.Context, app pgtype.UUID, placements []pgtype.UUID, lock bool) ([]dockerRouteShift, error) {
	if len(placements) == 0 {
		return nil, nil
	}
	query := `
SELECT r.id, p.id, r.exposure_mode, r.routing_mode, r.pending_operation_id IS NOT NULL, g.edge_server_id IS NOT NULL
FROM placements p
JOIN placement_groups g ON (g.org_id,g.id)=(p.org_id,p.group_id)
JOIN routes r ON (r.org_id,r.application_id,r.service_id,r.selected_group_id)=(p.org_id,p.application_id,p.service_id,p.group_id)
WHERE p.org_id=$1 AND p.application_id=$2 AND p.id=ANY($3::uuid[]) AND g.runtime='docker'
ORDER BY r.id`
	if lock {
		query += " FOR UPDATE OF r"
	}
	rows, err := db.raw.Query(ctx, query, db.org(), app, placements)
	if err != nil {
		return nil, databaseError("could not read routes for rollout approval", err)
	}
	defer rows.Close()
	var shifts []dockerRouteShift
	routes := make(map[pgtype.UUID]bool)
	targets := make(map[pgtype.UUID]bool)
	for rows.Next() {
		var shift dockerRouteShift
		var exposure, routing string
		var pending, hasEdge bool
		if err := rows.Scan(&shift.route, &shift.placement, &exposure, &routing, &pending, &hasEdge); err != nil {
			return nil, databaseError("could not read route for rollout approval", err)
		}
		if pending {
			return nil, errcode.PLAN003
		}
		if exposure != "edge" || routing != "single" || !hasEdge || routes[shift.route] || targets[shift.placement] {
			return nil, errcode.RUN002
		}
		shifts = append(shifts, shift)
		routes[shift.route], targets[shift.placement] = true, true
	}
	return shifts, databaseError("could not read routes for rollout approval", rows.Err())
}

func (db *tenantTx) approveDockerRouteShift(ctx context.Context, app, operation pgtype.UUID, placements []pgtype.UUID) error {
	shifts, err := db.dockerRouteShifts(ctx, app, placements, true)
	if err != nil {
		return err
	}
	for _, shift := range shifts {
		count, err := db.raw.Exec(ctx, `
WITH advanced AS (
    UPDATE routes SET route_generation=route_generation+1,updated_at=statement_timestamp()
    WHERE org_id=$1 AND id=$3
    RETURNING org_id,id,route_generation
)
INSERT INTO approved_docker_route_shifts(org_id,operation_id,placement_id,route_id,route_generation)
SELECT org_id,$2,$4,id,route_generation FROM advanced`, db.org(), operation, shift.route, shift.placement)
		if err := affected("could not approve route shift", count.RowsAffected(), err); err != nil {
			return err
		}
	}
	return nil
}

package postgres

import (
	"context"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/jackc/pgx/v5/pgtype"
)

func (db *tenantTx) approveDockerRouteShift(ctx context.Context, operation pgtype.UUID, placements []pgtype.UUID) error {
	if len(placements) == 0 {
		return nil
	}
	rows, err := db.raw.Query(ctx, `
SELECT r.id, p.id, r.exposure_mode, r.routing_mode, r.pending_operation_id IS NOT NULL, g.edge_server_id IS NOT NULL
FROM operations o
JOIN placements p ON (p.org_id,p.application_id)=(o.org_id,o.subject_id)
JOIN placement_groups g ON (g.org_id,g.id)=(p.org_id,p.group_id)
JOIN routes r ON (r.org_id,r.application_id,r.service_id,r.selected_group_id)=(p.org_id,p.application_id,p.service_id,p.group_id)
WHERE o.org_id=$1 AND o.id=$2 AND p.id=ANY($3::uuid[]) AND g.runtime='docker'
ORDER BY r.id
FOR UPDATE OF r`, db.org(), operation, placements)
	if err != nil {
		return databaseError("could not read routes for rollout approval", err)
	}
	defer rows.Close()
	type routeShift struct{ route, placement pgtype.UUID }
	var shifts []routeShift
	routes := make(map[pgtype.UUID]bool)
	targets := make(map[pgtype.UUID]bool)
	for rows.Next() {
		var shift routeShift
		var exposure, routing string
		var pending, hasEdge bool
		if err := rows.Scan(&shift.route, &shift.placement, &exposure, &routing, &pending, &hasEdge); err != nil {
			return databaseError("could not read route for rollout approval", err)
		}
		if pending {
			return errcode.PLAN003
		}
		if exposure != "edge" || routing != "single" || !hasEdge || routes[shift.route] || targets[shift.placement] {
			return errcode.RUN002
		}
		shifts = append(shifts, shift)
		routes[shift.route], targets[shift.placement] = true, true
	}
	if err := rows.Err(); err != nil {
		return databaseError("could not read routes for rollout approval", err)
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

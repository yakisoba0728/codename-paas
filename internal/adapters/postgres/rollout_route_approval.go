package postgres

import (
	"bytes"
	"context"
	"math"
	"slices"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/jackc/pgx/v5/pgtype"
)

type dockerRouteShift struct {
	route, placement, tunnel pgtype.UUID
	profile, port            string
}

func (db *tenantTx) dockerRouteShifts(ctx context.Context, app pgtype.UUID, placements []pgtype.UUID, lock bool) ([]dockerRouteShift, error) {
	if len(placements) == 0 {
		return nil, nil
	}
	query := `
SELECT r.id, p.id, r.tunnel_id, r.exposure_mode, r.port_name::text, r.routing_mode,
       r.pending_operation_id IS NOT NULL, EXISTS (SELECT ` + dockerGroupEdgeTargets + `),
       r.exposure_mode <> 'tunnel' OR EXISTS (
           SELECT FROM tunnels t WHERE (t.org_id,t.id,t.group_id)=(r.org_id,r.tunnel_id,g.id)
             AND t.runtime='docker' AND t.phase='Connected' AND t.remote_id IS NOT NULL
             AND t.observed_generation=t.generation AND t.delete_operation_id IS NULL
       )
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
	ports := make(map[pgtype.UUID]string)
	for rows.Next() {
		var shift dockerRouteShift
		var routing string
		var pending, hasEdge, tunnelReady bool
		if err := rows.Scan(&shift.route, &shift.placement, &shift.tunnel, &shift.profile, &shift.port, &routing, &pending, &hasEdge, &tunnelReady); err != nil {
			return nil, databaseError("could not read route for rollout approval", err)
		}
		if pending {
			return nil, errcode.PLAN003
		}
		port, routed := ports[shift.placement]
		if (shift.profile != "edge" && shift.profile != "tunnel") || routing != "single" ||
			!hasEdge || !tunnelReady || routes[shift.route] || (routed && port != shift.port) {
			return nil, errcode.RUN002
		}
		shifts = append(shifts, shift)
		routes[shift.route], ports[shift.placement] = true, shift.port
	}
	return shifts, databaseError("could not read routes for rollout approval", rows.Err())
}

func (db *tenantTx) approveDockerRouteShift(ctx context.Context, app, operation pgtype.UUID, placements []pgtype.UUID) error {
	shifts, err := db.dockerRouteShifts(ctx, app, placements, true)
	if err != nil {
		return err
	}
	// Leave room for the full Kubernetes sequence in a mixed rollout.
	const maxStagesPerPlacement = 8
	placementCount := len(placements)
	if placementCount > math.MaxInt32/maxStagesPerPlacement {
		return errcode.RUN002
	}
	placements = slices.Clone(placements)
	slices.SortFunc(placements, func(a, b pgtype.UUID) int { return bytes.Compare(a.Bytes[:], b.Bytes[:]) })
	logicalSteps, ordinals := make(map[pgtype.UUID]int32), make(map[pgtype.UUID]int32)
	logicalStep := int32(StageShift)
	for _, placement := range placements {
		logicalSteps[placement] = logicalStep
		logicalStep += int32(rolloutStages)
	}
	// Normal release commands keep their historical step numbers. Additional
	// route work is allocated beyond the normal steps and points back to Shift.
	firstExtra := int64(work.FirstRolloutRouteStep)
	if placementCount > 1 {
		firstExtra = int64(placementCount) * maxStagesPerPlacement
	}
	if int64(len(shifts)) > math.MaxInt32-firstExtra {
		return errcode.RUN002
	}
	extra := int32(firstExtra)
	for _, shift := range shifts {
		if err := lockRouteGeneration(ctx, db.raw, db.session.scope.Ref().OrganizationID, shift.route.Bytes); err != nil {
			return err
		}
		logical := logicalSteps[shift.placement]
		ordinal := ordinals[shift.placement]
		var step pgtype.Int4
		if ordinal > 0 || shift.profile == "tunnel" {
			step = pgtype.Int4{Int32: extra, Valid: true}
			extra++
		}
		ordinals[shift.placement]++
		count, err := db.raw.Exec(ctx, `
WITH advanced AS (
    UPDATE routes SET route_generation=route_generation+1,updated_at=statement_timestamp()
    WHERE org_id=$1 AND id=$3
    RETURNING org_id,id,route_generation
)
INSERT INTO approved_docker_route_shifts
    (org_id,operation_id,placement_id,route_id,route_generation,route_ordinal,logical_step_no,extra_step_no,profile,tunnel_id)
SELECT org_id,$2,$4,id,route_generation,$5,$6,$7,$8,$9 FROM advanced`, db.org(), operation, shift.route, shift.placement,
			ordinal, logical, step, shift.profile, shift.tunnel)
		if err := affected("could not approve route shift", count.RowsAffected(), err); err != nil {
			return err
		}
	}
	return nil
}

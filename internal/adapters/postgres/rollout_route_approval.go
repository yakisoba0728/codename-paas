package postgres

import (
	"context"
	"math"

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
SELECT r.id, p.id, p.desired_replicas > 1, r.tunnel_id, r.exposure_mode, r.port_name::text, r.routing_mode,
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
		var replicated, pending, hasEdge, tunnelReady bool
		if err := rows.Scan(&shift.route, &shift.placement, &replicated, &shift.tunnel, &shift.profile, &shift.port, &routing,
			&pending, &hasEdge, &tunnelReady); err != nil {
			return nil, databaseError("could not read route for rollout approval", err)
		}
		if pending {
			return nil, errcode.PLAN003
		}
		if _, routed := ports[shift.placement]; replicated && (routed || shift.profile == "tunnel") {
			return nil, errReplicatedRouteSet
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

// errReplicatedRouteSet refuses a route set the alpha cannot shift slot by slot.
// Extra route work names no slot, so a placement with more than one replica
// takes one edge route. D-012 keeps this a closed failure until replicated
// multi-route shifts are implemented, and the plan refuses it before approval.
var errReplicatedRouteSet = errcode.WithDetail(errcode.REQ006,
	"복제본이 2개 이상인 Docker 배치에는 edge 라우트 하나만 연결할 수 있습니다. 알파는 복제 배치의 터널 라우트와 여러 라우트의 전환을 지원하지 않습니다.")

// requireReplicableRoutes refuses, before approval, more than one replica for
// a Docker placement that has a tunnel route or more than one route.
func (db *tenantTx) requireReplicableRoutes(ctx context.Context, placement work.ID) error {
	var refused bool
	err := db.raw.QueryRow(ctx, `
SELECT coalesce(count(*) > 1 OR bool_or(r.exposure_mode='tunnel'),false)
FROM placements p
JOIN routes r ON (r.org_id,r.application_id,r.service_id,r.selected_group_id)=(p.org_id,p.application_id,p.service_id,p.group_id)
WHERE (p.org_id,p.id)=($1,$2)`, db.org(), postgresID(placement)).Scan(&refused)
	if err != nil {
		return databaseError("could not check the routes of a replicated placement", err)
	}
	if refused {
		return errReplicatedRouteSet
	}
	return nil
}

// Leave room for the full Kubernetes sequence in a mixed rollout.
const maxStagesPerPlacement = 8

func (db *tenantTx) approveDockerRouteShift(ctx context.Context, app, operation pgtype.UUID, placements []pgtype.UUID) error {
	shifts, err := db.dockerRouteShifts(ctx, app, placements, true)
	if err != nil {
		return err
	}
	placementCount := len(placements)
	if placementCount > math.MaxInt32/maxStagesPerPlacement {
		return errcode.RUN002
	}
	if len(shifts) == 0 {
		return nil
	}
	logicalSteps, err := db.dockerShiftSteps(ctx, app, operation, placements)
	if err != nil {
		return err
	}
	return db.reserveDockerRouteShifts(ctx, operation, shifts, logicalSteps, placementCount)
}

func (db *tenantTx) reserveDockerRouteShifts(ctx context.Context, operation pgtype.UUID, shifts []dockerRouteShift,
	logicalSteps map[pgtype.UUID]int32, placementCount int) error {
	ordinals := make(map[pgtype.UUID]int32)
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
		logical, exists := logicalSteps[shift.placement]
		if !exists {
			return errcode.PLAN003
		}
		ordinal := ordinals[shift.placement]
		var step pgtype.Int4
		if ordinal > 0 || shift.profile == "tunnel" {
			step = pgtype.Int4{Int32: extra, Valid: true}
			extra++
		}
		ordinals[shift.placement]++
		count, err := db.raw.Exec(ctx, `
WITH advanced AS (
    UPDATE routes SET route_generation=route_generation+1,updated_at=statement_timestamp(),certificate_expires_at=NULL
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

func (db *tenantTx) dockerShiftSteps(ctx context.Context, app, operation pgtype.UUID, placements []pgtype.UUID) (map[pgtype.UUID]int32, error) {
	rows, err := db.raw.Query(ctx, `
SELECT selected.id, (selected.first_step + $4)::integer
FROM operations AS o
JOIN change_plans AS p ON (p.org_id,p.id,p.plan_digest)=(o.org_id,o.plan_id,o.plan_digest)
LEFT JOIN operations AS parent ON o.action='planResolveHeldOperation' AND o.subject_kind='Operation'
    AND (parent.org_id,parent.id,parent.scope_key)=(o.org_id,o.subject_id,o.scope_key)
    AND parent.subject_kind='Application'
CROSS JOIN LATERAL (`+rolloutPlacementRanges+`
    WHERE (p.org_id,p.application_id)=(o.org_id,$2) AND p.id=ANY($3::uuid[])
      AND o.action<>'planAppRestart'
    UNION ALL
    `+restartTargetRanges(plannedRestartTargets)+`
) selected
WHERE (o.org_id,o.id)=($1,$5) AND selected.docker
  AND ((o.subject_kind='Application' AND o.subject_id=$2) OR parent.subject_id=$2)`, db.org(), app, placements, int32(StageShift), operation)
	if err != nil {
		return nil, databaseError("could not number approved Docker route shifts", err)
	}
	defer rows.Close()
	steps := make(map[pgtype.UUID]int32)
	for rows.Next() {
		var placement pgtype.UUID
		var step int32
		if err := rows.Scan(&placement, &step); err != nil {
			return nil, databaseError("could not decode approved Docker route step", err)
		}
		steps[placement] = step
	}
	return steps, databaseError("could not number approved Docker route shifts", rows.Err())
}

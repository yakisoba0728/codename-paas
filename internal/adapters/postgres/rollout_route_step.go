package postgres

import (
	"context"
	"strconv"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type DockerRouteShift struct {
	ID, Group, Target, Agent work.ID
	Operation                work.ID
	Generation, Enrollment   uint64
	Step                     work.StepNumber
	Host, Profile            string
}

// The successful deployment sequence uses four Docker steps per approved slot
// or six Kubernetes steps. Docker slots run in slot order, so slot n of a
// placement owns steps first_step+4(n-1) through first_step+4n-1. A Kubernetes
// restoration terminates the rollout at that placement.
const rolloutPlacementWidth = "CASE WHEN g.runtime='kubernetes' THEN 6 ELSE 4 * p.desired_replicas END"

const rolloutPlacementRanges = `
    SELECT p.id, row_number() OVER (ORDER BY p.id) - 1 AS target_index,
           coalesce(sum(` + rolloutPlacementWidth + `) OVER (
               ORDER BY p.id ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING), 0) AS first_step,
           ` + rolloutPlacementWidth + ` AS width, g.runtime='docker' AS docker, true AS per_slot
    FROM placements p
    JOIN placement_groups g ON (g.org_id,g.id)=(p.org_id,p.group_id)
`

// Restart commands follow the approved change order. A successful Kubernetes
// restart takes one command, and its restoration ends the restart.
const restartTargetWidth = "CASE WHEN g.runtime='kubernetes' THEN 1 ELSE 4 END"

func restartTargetRanges(targets string) string {
	return `
    SELECT placement.id, review.target_index,
           coalesce(sum(` + restartTargetWidth + `) OVER (
               ORDER BY review.target_index ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING), 0) AS first_step,
           ` + restartTargetWidth + ` AS width, g.runtime='docker' AS docker, false AS per_slot
    FROM LATERAL (` + targets + `) AS review
    JOIN placements placement ON (placement.org_id,placement.application_id,placement.id::text)
        =(o.org_id,o.subject_id,review.placement_id)
    JOIN placement_groups g ON (g.org_id,g.id)=(placement.org_id,placement.group_id)
`
}

const plannedRestartTargets = `
    SELECT review.change->>'Placement' AS placement_id, review.position - 1 AS target_index
    FROM jsonb_array_elements(CASE WHEN o.action='planAppRestart' THEN p.sanitized_diff->0->'Changes' END)
        WITH ORDINALITY AS review(change, position)
`

const approvedRestartTargets = `
    SELECT review.placement_id::text, review.step_no AS target_index
    FROM approved_restart_steps review
    WHERE (review.org_id,review.plan_id,review.plan_digest)=(o.org_id,o.plan_id,o.plan_digest)
      AND o.action='planAppRestart'
`

const dockerShiftStep = "coalesce(approved_shift.extra_step_no,approved_shift.logical_step_no,stage.logical_step - stage.phase + 2)"

// Extra route work inherits the approved logical Shift. Private pull work
// decodes to its logical Prepare, preserving the original Docker-only band.
func dockerStageSQL(step, restartTargets string) string {
	physical := step + "::integer"
	base := strconv.FormatUint(uint64(work.DockerPullStepBase), 10)
	limit := strconv.FormatUint(uint64(work.DockerPullStepLimit), 10)
	position := "(" + physical + "-" + base + ")"
	offset := "(" + position + " % " + strconv.Itoa(work.DockerPullRoundSize) + ")"
	layout := "(" + position + " / " + strconv.Itoa(work.DockerPullLayoutSize) + ")"
	isPull := physical + " >= " + base + " AND " + physical + " < " + limit
	return `
LEFT JOIN approved_docker_route_shifts AS extra_shift
    ON (extra_shift.org_id,extra_shift.operation_id,extra_shift.extra_step_no)=(o.org_id,o.id,` + physical + `)
CROSS JOIN LATERAL (
    SELECT o.release_id IS NOT NULL OR o.action = 'planAppRestart' AS lifecycle,
           (` + isPull + `) AS pull_step,
           (` + isPull + `) AND ` + offset + ` % 2 = 0 AS pull_delivery,
           CASE WHEN ` + isPull + ` THEN ` + offset + ` / 2 * 4 + ` + layout + ` % 2 * 2 + ` + layout + ` / 2
                ELSE coalesce(extra_shift.logical_step_no,` + physical + `) END AS logical_step
) AS kind
LEFT JOIN LATERAL (
    SELECT selected.target_index,
           CASE WHEN extra_shift.placement_id IS NULL THEN kind.logical_step ELSE (selected.first_step + 2)::integer END AS logical_step,
           CASE WHEN extra_shift.placement_id IS NULL THEN ((kind.logical_step - selected.first_step) % 4)::integer ELSE 2 END AS phase,
           CASE WHEN NOT selected.per_slot THEN NULL
                WHEN extra_shift.placement_id IS NULL THEN ((kind.logical_step - selected.first_step) / 4 + 1)::integer
                ELSE 1 END AS slot
    FROM (` + rolloutPlacementRanges + `
        JOIN release_placements rp ON (rp.org_id,rp.placement_id)=(p.org_id,p.id)
        WHERE (rp.org_id,rp.release_id)=(o.org_id,o.release_id)
        UNION ALL
        ` + restartTargetRanges(restartTargets) + `
    ) selected
    WHERE selected.docker AND (extra_shift.placement_id=selected.id OR (
        extra_shift.placement_id IS NULL
        AND kind.logical_step >= selected.first_step AND kind.logical_step < selected.first_step + selected.width
    ))
) AS rollout_stage ON kind.lifecycle
CROSS JOIN LATERAL (
    SELECT kind.lifecycle,kind.pull_step,kind.pull_delivery,
           coalesce(rollout_stage.logical_step,kind.logical_step) AS logical_step,
           coalesce(rollout_stage.target_index::integer,kind.logical_step) AS target_index,
           coalesce(rollout_stage.phase,0) AS phase, rollout_stage.slot
    WHERE NOT kind.lifecycle OR rollout_stage.target_index IS NOT NULL
) AS stage`
}

// g is the route's placement group.
const dockerGroupEdgeTargets = `
    FROM servers edge_server
    JOIN targets edge_target ON (edge_target.org_id,edge_target.server_id)=(edge_server.org_id,edge_server.id)
    JOIN placement_group_targets member ON (member.org_id,member.target_id)=(edge_target.org_id,edge_target.id)
    WHERE (edge_server.org_id,edge_server.id,member.group_id)=(g.org_id,g.edge_server_id,g.id)
      AND edge_target.runtime='docker' AND edge_server.decommissioned_at IS NULL AND 'edge'=ANY(edge_server.roles)`

const dockerRouteShiftTarget = `
    SELECT r.id, r.selected_group_id, r.host::text, r.route_generation::bigint, edge.id AS target,
           a.id AS agent, a.enrollment_generation::bigint
    FROM routes r
    JOIN placement_groups g ON (g.org_id,g.id)=(r.org_id,r.selected_group_id)
    JOIN LATERAL (SELECT edge_target.org_id,edge_target.id ` + dockerGroupEdgeTargets + `) edge ON true
    JOIN agents a ON (a.org_id,a.target_id)=(edge.org_id,edge.id)
    WHERE (r.org_id,r.id,r.route_generation)=(approved_shift.org_id,approved_shift.route_id,approved_shift.route_generation)
      AND (r.application_id,r.service_id,r.selected_group_id)=(placement.application_id,placement.service_id,placement.group_id)
      AND r.exposure_mode=approved_shift.profile AND r.tunnel_id IS NOT DISTINCT FROM approved_shift.tunnel_id
      AND r.routing_mode='single' AND r.pending_operation_id IS NULL
      AND (r.exposure_mode='edge' OR EXISTS (
          SELECT FROM tunnels t WHERE (t.org_id,t.id,t.group_id)=(r.org_id,r.tunnel_id,g.id)
            AND t.runtime='docker' AND t.delete_operation_id IS NULL
      ))
      AND a.approved_roles=ARRAY['edge']::agent_role[] AND a.approved_at IS NOT NULL AND a.revoked_at IS NULL
      AND a.trust_generation=o.trust_generation`

const dockerRouteShiftJoin = `
LEFT JOIN LATERAL (
    SELECT saved.org_id,saved.route_id,saved.route_generation,saved.profile,saved.tunnel_id,saved.extra_step_no,
           stage.logical_step - stage.phase + 2 AS logical_step_no
    FROM approved_docker_route_shifts saved
    WHERE (saved.org_id,saved.operation_id,saved.placement_id)=(o.org_id,o.id,placement.id)
      AND saved.route_ordinal=coalesce(extra_shift.route_ordinal,0)
) AS approved_shift ON true
LEFT JOIN LATERAL (` + dockerRouteShiftTarget + `
) AS shift ON true`

func (store *Store) DockerRouteShiftsForStep(ctx context.Context, key ports.StepKey, placement work.ID) ([]DockerRouteShift, error) {
	var shifts []DockerRouteShift
	err := store.inWorkerTx(ctx, key.OrganizationID, func(tx pgx.Tx, _ *sqlgen.Queries) error {
		var err error
		shifts, err = loadApprovedRouteShifts(ctx, tx, key, placement)
		return err
	})
	return shifts, err
}

func (tx *SigningStepTx) DockerRouteShifts(ctx context.Context, e ManagedStepEvidence) ([]DockerRouteShift, error) {
	key := tx.key
	key.Step = e.LogicalStep - work.StepNumber(e.Stage) + work.StepNumber(StageShift)
	return loadApprovedRouteShifts(ctx, tx.tx, key, e.Placement)
}

func loadApprovedRouteShifts(ctx context.Context, tx pgx.Tx, key ports.StepKey, placement work.ID) ([]DockerRouteShift, error) {
	rows, err := tx.Query(ctx, `
SELECT shift.id,shift.selected_group_id,shift.target,shift.agent,shift.route_generation,shift.enrollment_generation,
       coalesce(approved_shift.extra_step_no,$5::integer),
       shift.host,approved_shift.profile,o.id
FROM approved_docker_route_shifts approved_shift
JOIN operations o ON (o.org_id,o.id)=(approved_shift.org_id,approved_shift.operation_id)
JOIN placements placement ON (placement.org_id,placement.id)=(approved_shift.org_id,approved_shift.placement_id)
LEFT JOIN LATERAL (`+dockerRouteShiftTarget+`) AS shift ON true
WHERE (approved_shift.org_id,approved_shift.placement_id,o.trust_generation)=($1,$3,$4)
  AND approved_shift.operation_id=coalesce((
      SELECT child.id FROM operations child
      JOIN operations parent ON (parent.org_id,parent.id,parent.scope_kind,parent.project_id,parent.environment_id,parent.release_id,parent.trust_generation)=
          (child.org_id,child.subject_id,child.scope_kind,child.project_id,child.environment_id,child.release_id,child.trust_generation)
      JOIN change_plans p ON (p.org_id,p.id,p.plan_digest)=(child.org_id,child.plan_id,child.plan_digest)
      WHERE (parent.org_id,parent.id)=($1,$2) AND child.subject_kind='Operation'
        AND child.action='planResolveHeldOperation' AND child.phase='Succeeded'
        AND p.phase='Applied' AND p.actor_kind='human' AND p.typed_input->>'resolution'='retry'
        AND EXISTS (SELECT FROM approved_docker_route_shifts s
          WHERE (s.org_id,s.operation_id,s.placement_id)=(child.org_id,child.id,$3))
      ORDER BY child.id LIMIT 1
  ),$2)
ORDER BY approved_shift.route_ordinal`, postgresID(key.OrganizationID), postgresID(work.ID(key.OperationID)), postgresID(placement),
		signedStepGeneration(uint64(key.TrustGeneration)), signedStepNumber(uint32(key.Step)))
	if err != nil {
		return nil, databaseError("could not read approved Docker route shifts", err)
	}
	defer rows.Close()
	var shifts []DockerRouteShift
	for rows.Next() {
		var fields dockerRouteShiftFields
		var operation pgtype.UUID
		if err := rows.Scan(&fields.ID, &fields.Group, &fields.Target, &fields.Agent, &fields.Generation, &fields.Enrollment,
			&fields.Step, &fields.Host, &fields.Profile, &operation); err != nil {
			return nil, databaseError("could not decode approved Docker route shift", err)
		}
		if !fields.ID.Valid {
			return nil, errcode.RUN002
		}
		shift := fields.shift()
		if operation.Bytes != work.ID(key.OperationID) {
			shift.Operation = operation.Bytes
		}
		shifts = append(shifts, shift)
	}
	return shifts, databaseError("could not read approved Docker route shifts", rows.Err())
}

type dockerRouteShiftFields struct {
	ID, Group, Target, Agent pgtype.UUID
	Generation, Enrollment   pgtype.Int8
	Step                     pgtype.Int4
	Host, Profile            pgtype.Text
}

func (row dockerRouteShiftFields) shift() DockerRouteShift {
	return DockerRouteShift{ID: row.ID.Bytes, Group: row.Group.Bytes, Target: row.Target.Bytes, Agent: row.Agent.Bytes,
		Generation: unsignedCounter(row.Generation.Int64), Enrollment: unsignedCounter(row.Enrollment.Int64),
		Step: work.StepNumber(unsignedStepNumber(row.Step.Int32)), Host: row.Host.String, Profile: row.Profile.String}
}

func (store *Store) PrepareDockerShift(ctx context.Context, key ports.StepKey, approved DockerRouteShift,
	input func(DockerStep) ([]byte, work.Digest, error)) (ports.LeaseFence, error) {
	if approved.ID == (work.ID{}) || key.Step != approved.Step {
		return ports.LeaseFence{}, errcode.WORK001
	}
	return store.prepareDockerStep(ctx, key, approved, input)
}

func (step *DockerStep) bindRoute(approved DockerRouteShift) error {
	if step.Stage != StageShift {
		if approved.ID != (work.ID{}) {
			return errcode.WORK001
		}
		return nil
	}
	if approved != step.Shift || approved.ID == (work.ID{}) {
		return errcode.WORK001
	}
	step.Target, step.Agent = approved.Target, approved.Agent
	step.Resource, step.Generation, step.Enrollment = approved.ID, approved.Generation, approved.Enrollment
	return nil
}

func DockerPreparedSteps(step work.StepNumber, pullVersion work.ID) []int32 {
	if pullVersion == (work.ID{}) {
		return []int32{signedStepNumber(uint32(step))}
	}
	_, first := work.DockerPullSteps(step, false)
	_, retry := work.DockerPullSteps(step, true)
	return []int32{signedStepNumber(uint32(first)), signedStepNumber(uint32(retry))}
}

// approvedDockerSlot binds a Docker step to the active assignment its approved
// rollout position names. A release step owns exactly one slot of its
// placement. Other steps keep the single-slot contract. A replicated
// placement has no extra route work, because that work names no slot.
func approvedDockerSlot(assignment string) string {
	return `(CASE WHEN stage.slot IS NOT NULL THEN ` + assignment + `.slot = stage.slot
        AND stage.slot BETWEEN 1 AND placement.desired_replicas
        AND (placement.desired_replicas = 1 OR (placement.server_pin IS NULL AND NOT EXISTS (
            SELECT FROM approved_docker_route_shifts extra
            WHERE (extra.org_id,extra.operation_id,extra.placement_id)=(o.org_id,o.id,placement.id)
              AND extra.extra_step_no IS NOT NULL)))
    ELSE ` + assignment + `.slot = 1 AND placement.desired_replicas = 1 END)`
}

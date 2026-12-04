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
	Generation, Enrollment   uint64
	Step                     work.StepNumber
	Host, Profile            string
}

// An extra physical route step inherits the API-approved placement and logical
// Shift step. The normal four-stage numbering remains valid for older approvals.
func dockerStageSQL(step string) string {
	physical := step + "::integer"
	base := strconv.FormatUint(uint64(work.DockerPullStepBase), 10)
	limit := strconv.FormatUint(uint64(work.DockerPullStepLimit), 10)
	offset := "((" + physical + "-" + base + ") % " + strconv.Itoa(work.DockerPullRoundSize) + ")"
	isPull := physical + " >= " + base + " AND " + physical + " < " + limit
	return `
LEFT JOIN approved_docker_route_shifts AS extra_shift
    ON (extra_shift.org_id,extra_shift.operation_id,extra_shift.extra_step_no)=(o.org_id,o.id,` + step + `::integer)
CROSS JOIN LATERAL (
    SELECT lifecycle, logical_step, pull_step, pull_delivery,
           CASE WHEN lifecycle THEN logical_step / 4 ELSE logical_step END AS target_index,
           CASE WHEN lifecycle THEN logical_step % 4 ELSE 0 END AS phase
    FROM (SELECT o.release_id IS NOT NULL OR o.action = 'planAppRestart' AS lifecycle,
                 (` + isPull + `) AS pull_step,
                 (` + isPull + `) AND ` + offset + ` % 2 = 0 AS pull_delivery,
                 CASE WHEN ` + isPull + ` THEN ` + offset + ` / 2 * 4
                      ELSE coalesce(extra_shift.logical_step_no,` + physical + `) END AS logical_step) AS kind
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
LEFT JOIN approved_docker_route_shifts AS approved_shift
    ON (approved_shift.org_id,approved_shift.operation_id,approved_shift.placement_id)=(o.org_id,o.id,placement.id)
    AND approved_shift.route_ordinal=coalesce(extra_shift.route_ordinal,0)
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
	key.Step = e.LogicalStep
	return loadApprovedRouteShifts(ctx, tx.tx, key, e.Placement)
}

func loadApprovedRouteShifts(ctx context.Context, tx pgx.Tx, key ports.StepKey, placement work.ID) ([]DockerRouteShift, error) {
	rows, err := tx.Query(ctx, `
SELECT shift.id,shift.selected_group_id,shift.target,shift.agent,shift.route_generation,shift.enrollment_generation,
       coalesce(approved_shift.extra_step_no,approved_shift.logical_step_no,$5::integer),
       shift.host,approved_shift.profile
FROM approved_docker_route_shifts approved_shift
JOIN operations o ON (o.org_id,o.id)=(approved_shift.org_id,approved_shift.operation_id)
JOIN placements placement ON (placement.org_id,placement.id)=(approved_shift.org_id,approved_shift.placement_id)
LEFT JOIN LATERAL (`+dockerRouteShiftTarget+`) AS shift ON true
WHERE (approved_shift.org_id,approved_shift.operation_id,approved_shift.placement_id,o.trust_generation)=($1,$2,$3,$4)
ORDER BY approved_shift.route_ordinal`, postgresID(key.OrganizationID), postgresID(work.ID(key.OperationID)), postgresID(placement),
		signedStepGeneration(uint64(key.TrustGeneration)), signedStepNumber(uint32(RolloutStep(key.Step, StageShift))))
	if err != nil {
		return nil, databaseError("could not read approved Docker route shifts", err)
	}
	defer rows.Close()
	var shifts []DockerRouteShift
	for rows.Next() {
		var fields dockerRouteShiftFields
		if err := rows.Scan(&fields.ID, &fields.Group, &fields.Target, &fields.Agent, &fields.Generation, &fields.Enrollment,
			&fields.Step, &fields.Host, &fields.Profile); err != nil {
			return nil, databaseError("could not decode approved Docker route shift", err)
		}
		if !fields.ID.Valid {
			return nil, errcode.RUN002
		}
		shifts = append(shifts, fields.shift())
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

func DockerPreparedSteps(logical work.StepNumber, pullVersion work.ID) []int32 {
	step := RolloutStep(logical, StagePrepare)
	if pullVersion == (work.ID{}) {
		return []int32{signedStepNumber(uint32(step))}
	}
	_, first := work.DockerPullSteps(step, false)
	_, retry := work.DockerPullSteps(step, true)
	return []int32{signedStepNumber(uint32(first)), signedStepNumber(uint32(retry))}
}

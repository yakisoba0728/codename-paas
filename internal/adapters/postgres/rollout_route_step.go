package postgres

import (
	"context"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type DockerRouteShift struct {
	ID, Group, Target, Agent work.ID
	Generation, Enrollment   uint64
	Host                     string
}

const dockerRouteShiftJoin = `
LEFT JOIN approved_docker_route_shifts AS approved_shift
    ON (approved_shift.org_id,approved_shift.operation_id,approved_shift.placement_id)=(o.org_id,o.id,placement.id)
LEFT JOIN LATERAL (
    SELECT r.id, r.selected_group_id, r.host::text, r.route_generation::bigint, edge.id AS target,
           a.id AS agent, a.enrollment_generation::bigint
    FROM routes r
    JOIN placement_groups g ON (g.org_id,g.id)=(r.org_id,r.selected_group_id)
    JOIN targets edge ON (edge.org_id,edge.server_id)=(g.org_id,g.edge_server_id)
    JOIN placement_group_targets gt ON (gt.org_id,gt.group_id,gt.target_id)=(g.org_id,g.id,edge.id)
    JOIN servers server ON (server.org_id,server.id)=(edge.org_id,edge.server_id)
    JOIN agents a ON (a.org_id,a.target_id)=(edge.org_id,edge.id)
    WHERE (r.org_id,r.id,r.route_generation)=(approved_shift.org_id,approved_shift.route_id,approved_shift.route_generation)
      AND (r.application_id,r.service_id,r.selected_group_id)=(placement.application_id,placement.service_id,placement.group_id)
      AND r.exposure_mode='edge' AND r.routing_mode='single' AND r.pending_operation_id IS NULL
      AND edge.runtime='docker' AND server.decommissioned_at IS NULL AND 'edge'=ANY(server.roles)
      AND a.approved_roles=ARRAY['edge']::agent_role[] AND a.approved_at IS NOT NULL AND a.revoked_at IS NULL
      AND a.trust_generation=o.trust_generation
) AS shift ON true`

func (store *Store) PrepareDockerShift(ctx context.Context, key ports.StepKey, approved DockerRouteShift,
	input func(DockerStep) ([]byte, work.Digest, error)) (ports.LeaseFence, error) {
	if approved.ID == (work.ID{}) {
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
	if step.Routes != 1 || approved != step.Shift || approved.ID == (work.ID{}) {
		return errcode.WORK001
	}
	step.Target, step.Agent = approved.Target, approved.Agent
	step.Resource, step.Generation, step.Enrollment = approved.ID, approved.Generation, approved.Enrollment
	return nil
}

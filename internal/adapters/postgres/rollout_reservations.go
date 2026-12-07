package postgres

import (
	"context"

	"github.com/codename-dev/codename/internal/domain/inventory"
	"github.com/codename-dev/codename/internal/domain/placement"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func (db *tenantTx) approveDockerPlacementMembers(ctx context.Context, operation pgtype.UUID) error {
	_, err := db.raw.Exec(ctx, `
INSERT INTO approved_docker_placement_members (org_id,operation_id,placement_id,group_generation,target_id,target_generation,agent_id,enrollment_generation)
SELECT rp.org_id,rp.release_id,p.id,g.generation,t.id,t.generation,a.id,a.enrollment_generation
FROM release_placements rp
JOIN placements p ON (p.org_id,p.id)=(rp.org_id,rp.placement_id)
JOIN placement_groups g ON (g.org_id,g.id)=(p.org_id,p.group_id)
JOIN placement_group_targets m ON (m.org_id,m.group_id)=(g.org_id,g.id)
JOIN targets t ON (t.org_id,t.id)=(m.org_id,m.target_id)
JOIN agents a ON (a.org_id,a.target_id)=(t.org_id,t.id)
JOIN operations o ON (o.org_id,o.id)=(rp.org_id,rp.release_id)
WHERE rp.org_id=$1 AND rp.release_id=$2 AND g.runtime='docker' AND t.runtime='docker'
    AND a.approved_at IS NOT NULL AND a.revoked_at IS NULL AND a.trust_generation=o.trust_generation
    AND a.approved_roles=ARRAY['workload']::agent_role[]`, db.org(), operation)
	return databaseError("could not record approved Docker placement members", err)
}

type initialDockerPlacement struct {
	id, pin   work.ID
	replicas  int32
	supported bool
}

// maxInitialDockerReplicas bounds one placement's first reservation. Every
// slot takes a distinct workload host, so the bound follows the group size.
const maxInitialDockerReplicas = 32

// EnsureDockerRolloutReservations reserves missing slots before loading rollout
// targets. A placement without slots reserves all of its replicas at once, one
// distinct approved workload host per slot. A scaled-up placement keeps its
// active slots and places each new slot on a host that holds none (D-012).
// Existing assignments stay put across deploy, rollback and restart.
func (s *Store) EnsureDockerRolloutReservations(ctx context.Context, scope model.TenantScope, app work.ID, operation model.OperationID) error {
	var missing []initialDockerPlacement
	err := s.InTenantTx(ctx, scope, ports.ReadOnly, func(ctx context.Context, raw ports.TenantTx) error {
		db := raw.(*tenantTx)
		var err error
		missing, err = db.missingDockerPlacements(ctx, app, operation)
		return err
	})
	if err != nil {
		return err
	}
	for _, target := range missing {
		if !target.reservable() {
			return errcode.RUN002
		}
		if err := s.reserveInitialDockerSlot(ctx, scope, operation, target); err != nil {
			return err
		}
	}
	return nil
}

func (p initialDockerPlacement) reservable() bool {
	if !p.supported || p.replicas < 1 || p.replicas > maxInitialDockerReplicas {
		return false
	}
	// A pinned placement names one host, so it cannot hold more than one slot.
	return p.replicas == 1 || p.pin == (work.ID{})
}

func (db *tenantTx) missingDockerPlacements(ctx context.Context, app work.ID, op model.OperationID) ([]initialDockerPlacement, error) {
	ref := db.session.scope.Ref()
	operation := postgresID(work.ID(op))
	row, err := db.loadScopedDeployment(ctx, sqlgen.LoadScopedHeldDeploymentParams{
		OrgID: db.org(), ID: operation, InstallationID: postgresID(ref.InstallationID),
		ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID),
	})
	if err != nil {
		return nil, requiredLookupError(err)
	}
	if !row.ReleaseID.Valid || !model.OperationPhase(row.Phase).AllowsNewEffect() {
		return nil, nil
	}
	if !row.AppliedReview || !rolloutApplicationMatches(row, app) {
		return nil, errcode.PLAN003
	}
	if rolloutHoldReason(row) != "" {
		// A run retiring its failed candidate reserves nothing new.
		exempt, err := db.discardExempt(ctx, ref, app, work.ID(op), row)
		if err != nil || exempt {
			return nil, err
		}
		return nil, errcode.PLAN003
	}
	rows, err := db.raw.Query(ctx, `
SELECT p.id,p.server_pin,p.desired_replicas,
       coalesce(NOT (r.immutable_spec->'services'->s.name::text ?| ARRAY['volumes','resources','probes']),false)
       AND (`+dockerReservationEnvironmentPredicate+`)
       AND NOT EXISTS (
           SELECT FROM jsonb_array_elements(r.immutable_spec->'placements') declared
           WHERE declared->>'name'=p.name::text AND declared->'scheduling' ? 'require'
       )
       -- Extra route work has no slot, so a replicated placement allows none.
       AND (p.desired_replicas = 1 OR NOT EXISTS (
           SELECT FROM approved_docker_route_shifts extra
           WHERE (extra.org_id,extra.operation_id,extra.placement_id)=(rp.org_id,$3,p.id)
             AND extra.extra_step_no IS NOT NULL
       )) AS supported
FROM release_placements rp
JOIN releases rls ON (rls.org_id,rls.id)=(rp.org_id,rp.release_id)
JOIN revisions r ON (r.org_id,r.id)=(rls.org_id,rls.revision_id)
JOIN placements p ON (p.org_id,p.id)=(rp.org_id,rp.placement_id)
JOIN placement_groups g ON (g.org_id,g.id)=(p.org_id,p.group_id)
JOIN services s ON (s.org_id,s.id)=(p.org_id,p.service_id)
WHERE rp.org_id=$1 AND rp.release_id=$2 AND g.runtime='docker'
  -- A scale-up keeps the active slots and reserves only the missing ones.
  AND (SELECT count(*) FROM assignments a WHERE (a.org_id,a.placement_id)=(p.org_id,p.id) AND a.retired_at IS NULL) < p.desired_replicas
ORDER BY p.id`, db.org(), row.ReleaseID, operation)
	if err != nil {
		return nil, databaseError("could not read unassigned Docker placements", err)
	}
	result, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (initialDockerPlacement, error) {
		var item initialDockerPlacement
		var p, pin pgtype.UUID
		err := row.Scan(&p, &pin, &item.replicas, &item.supported)
		item.id, item.pin = p.Bytes, pin.Bytes
		return item, err
	})
	return result, databaseError("could not read unassigned Docker placements", err)
}

func (s *Store) reserveInitialDockerSlot(ctx context.Context, scope model.TenantScope, op model.OperationID, selected initialDockerPlacement) error {
	if selected.replicas < 1 || !selected.reservable() {
		return errcode.RUN002
	}
	replicas := uint32(selected.replicas)
	store := ReservationStore{Store: s, IDs: id.Random{}, Capacity: func(ctx context.Context, tx ports.TenantTx, group work.ID) ([]placement.Candidate, error) {
		return tx.(*tenantTx).dockerReservationCandidates(ctx, op, selected.id, group)
	}}
	_, err := store.Reserve(ctx, scope, op, selected.id, func(snapshot placement.Snapshot) (placement.Plan, error) {
		request := placement.Request{PlacementID: selected.id, Runtime: work.RuntimeDocker, Replicas: replicas, ServerPin: selected.pin}
		return placement.Resolve(request, snapshot)
	})
	return err
}

func (db *tenantTx) dockerReservationCandidates(ctx context.Context, op model.OperationID, placementID, group work.ID) ([]placement.Candidate, error) {
	rows, err := db.raw.Query(ctx, `
SELECT t.id, t.server_id, a.id
FROM approved_docker_placement_members approved
JOIN placement_groups g ON (g.org_id,g.id,g.generation)=(approved.org_id,$4,approved.group_generation)
JOIN placement_group_targets m ON (m.org_id,m.group_id,m.target_id)=(g.org_id,g.id,approved.target_id)
JOIN targets t ON (t.org_id,t.id,t.generation)=(m.org_id,m.target_id,approved.target_generation)
JOIN servers host ON (host.org_id,host.id)=(t.org_id,t.server_id)
JOIN operations o ON (o.org_id,o.id)=(approved.org_id,approved.operation_id)
JOIN agents a ON (a.org_id,a.id,a.target_id,a.enrollment_generation,a.trust_generation)
       =(approved.org_id,approved.agent_id,t.id,approved.enrollment_generation,o.trust_generation)
JOIN agent_progress_checkpoints c ON (c.org_id,c.agent_id,c.enrollment_generation,c.trust_generation)
       =(a.org_id,a.id,a.enrollment_generation,a.trust_generation)
WHERE approved.org_id=$1 AND approved.operation_id=$2 AND approved.placement_id=$3
  AND c.docker_workload_capable AND c.docker_workload_lease_until > statement_timestamp() AND c.active_session_id IS NOT NULL
  AND host.decommissioned_at IS NULL AND NOT host.isolation_degraded AND host.roles @> ARRAY['workload']::agent_role[]
  AND a.approved_at IS NOT NULL AND a.revoked_at IS NULL AND a.approved_roles=ARRAY['workload']::agent_role[]`,
		db.org(), postgresID(work.ID(op)), postgresID(placementID), postgresID(group))
	if err != nil {
		return nil, databaseError("could not read Docker reservation candidates", err)
	}
	result, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (placement.Candidate, error) {
		var target, server, agent pgtype.UUID
		err := row.Scan(&target, &server, &agent)
		return placement.Candidate{
			Eligible: true, CapacityUnverified: true,
			Target: inventory.Target{NodeID: server.Bytes, Ref: work.TargetRef{Kind: work.RuntimeDocker, TargetID: target.Bytes, AgentID: agent.Bytes},
				Capabilities: runtime.CapabilitySet{Runtime: work.RuntimeDocker, Version: work.DockerRevisionCapability}},
		}, err
	})
	return result, databaseError("could not read Docker reservation candidates", err)
}

// RejectUnplacedDockerRollout makes a placement refusal visible without
// changing an operation that has already sent runtime work.
func (s *Store) RejectUnplacedDockerRollout(ctx context.Context, scope model.TenantScope, op model.OperationID) error {
	return s.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		db := tx.(*tenantTx)
		_, err := db.raw.Exec(ctx, `
WITH refused AS (
    UPDATE operations o SET phase='Failed',failure_class=$3,finished_at=statement_timestamp()
    WHERE o.org_id=$1 AND o.id=$2 AND o.release_id IS NOT NULL AND o.phase IN ('Queued','Resolve','Publish')
      AND o.finished_at IS NULL AND o.cancel_requested_at IS NULL
      AND NOT EXISTS (SELECT FROM operation_steps s WHERE (s.org_id,s.operation_id)=(o.org_id,o.id))
    RETURNING org_id, release_id
)
UPDATE releases r SET phase='Degraded' FROM refused
WHERE (r.org_id,r.id)=(refused.org_id,refused.release_id)`,
			db.org(), postgresID(work.ID(op)), model.FailureResourceUnavailable)
		return databaseError("could not record Docker placement refusal", err)
	})
}

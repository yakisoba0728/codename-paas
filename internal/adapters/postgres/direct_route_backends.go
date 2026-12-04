package postgres

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type DirectRouteBackend struct {
	agent    work.ID
	Endpoint work.ApprovedEndpoint
	Port     uint32
	Review   RouteBackendReview
}

// DirectRouteEncoder derives a route work input without widening its approved
// server set. A nil endpoint keeps an approved backend in its legacy form.
type DirectRouteEncoder func([]byte, work.Digest, func(work.ID, string, uint32) (*work.ApprovedEndpoint, error)) ([]byte, error)

func bindDirectRouteBackends(ctx context.Context, tx pgx.Tx, key ports.StepKey, edge EdgeWork,
	expected work.Digest, encode DirectRouteEncoder, verify func(DirectRouteBackend, time.Time) error,
) (EdgeWork, error) {
	if edge.Binding.Remove || encode == nil {
		return edge, unavailableAdoption(expected)
	}
	binding := edge.Binding
	capable, err := edgeRouteBinding(ctx, tx, key, DockerRouteShift{Agent: binding.Agent, Target: binding.Target, Enrollment: uint64(binding.Enrollment)})
	if err != nil {
		return edge, err
	}
	if !capable {
		return edge, unavailableAdoption(expected)
	}
	var applied []DirectRouteBackend
	edge.CanonicalInput, err = encode(edge.CanonicalInput, expected, func(id work.ID, host string, port uint32) (*work.ApprovedEndpoint, error) {
		backend, err := readDirectBackend(ctx, tx, binding, id, host)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		backend.Port = port
		applied = append(applied, backend)
		return &backend.Endpoint, nil
	})
	if err == nil && verify != nil {
		err = verifyDirectBackends(ctx, tx, binding, applied, verify)
	}
	return edge, err
}

func readDirectBackend(ctx context.Context, tx pgx.Tx, route ports.EdgeWorkBinding, server work.ID, host string) (DirectRouteBackend, error) {
	var agent, revision, placement, target pgtype.UUID
	var addresses []string
	var candidates int64
	err := tx.QueryRow(ctx, `
SELECT a.id,current.active_revision_id,p.id,slot.target_id,count(*) OVER (),ARRAY(
 SELECT instance->>'private_uplink'
 FROM resource_observations observation
 CROSS JOIN LATERAL jsonb_array_elements(observation.observation->'docker_serving_revisions') instance
 WHERE (observation.org_id,observation.target_id,observation.agent_id,observation.report_session_id)
      =(a.org_id,a.target_id,a.id,cp.active_session_id)
   AND observation.observation->>'resource_id'=r.service_id::text
   AND (instance->>'revision_id',instance->>'placement_id',instance->>'slot')=(current.active_revision_id::text,p.id::text,slot.slot::text)
 LIMIT 2
)
FROM routes r
JOIN placements p ON (p.org_id,p.project_id,p.environment_id,p.application_id,p.service_id,p.group_id)
    =(r.org_id,r.project_id,r.environment_id,r.application_id,r.service_id,r.selected_group_id)
JOIN assignments slot ON (slot.org_id,slot.placement_id,slot.server_id,slot.active_group_id)=(p.org_id,p.id,$6,p.group_id)
JOIN servers server ON (server.org_id,server.id)=(slot.org_id,slot.server_id)
JOIN targets t ON (t.org_id,t.id,t.server_id)=(slot.org_id,slot.target_id,server.id)
JOIN agents a ON (a.org_id,a.target_id,a.trust_generation)=(slot.org_id,t.id,$7)
JOIN agent_progress_checkpoints cp ON (cp.org_id,cp.agent_id,cp.trust_generation,cp.enrollment_generation)
    =(a.org_id,a.id,a.trust_generation,a.enrollment_generation)
LEFT JOIN release_placement_states current ON (current.org_id,current.placement_id)=(p.org_id,p.id)
WHERE (r.org_id,r.project_id,r.environment_id,r.id,r.selected_group_id)=($1,$2,$3,$4,$5)
  AND a.approved_at IS NOT NULL AND a.revoked_at IS NULL AND a.approved_roles=ARRAY['workload']::agent_role[]
  AND t.runtime='docker' AND cp.docker_serving_capable
  AND server.private_address=$8::inet AND server.decommissioned_at IS NULL`,
		postgresID(route.Organization), postgresID(route.Project), postgresID(route.Environment), postgresID(route.Route),
		postgresID(route.Group), postgresID(server), signedStepGeneration(uint64(route.Trust)), host).
		Scan(&agent, &revision, &placement, &target, &candidates, &addresses)
	if errors.Is(err, pgx.ErrNoRows) {
		return DirectRouteBackend{}, err
	}
	if err != nil {
		return DirectRouteBackend{}, databaseError("could not locate the direct route backend", err)
	}
	if candidates != 1 || !revision.Valid || len(addresses) != 1 {
		return DirectRouteBackend{}, errcode.RUN002
	}
	address, err := netip.ParseAddrPort(addresses[0])
	if err != nil || !validate.PrivateBackendIP(address.Addr()) || address.Addr().String() != host || address.Port() == 0 {
		return DirectRouteBackend{}, errcode.RUN002
	}
	return DirectRouteBackend{agent: agent.Bytes, Endpoint: work.ApprovedEndpoint{
		Host: host, Port: address.Port(), Binding: work.RouteBackendBinding{
			ID: server, Revision: revision.Bytes, Placement: placement.Bytes, Target: target.Bytes,
		},
	}}, nil
}

func verifyDirectBackends(ctx context.Context, tx pgx.Tx, binding ports.EdgeWorkBinding, backends []DirectRouteBackend,
	verify func(DirectRouteBackend, time.Time) error,
) error {
	request := ports.TransitionAdoptionRequest{Scope: model.ScopeRef{InstallationID: binding.Installation,
		OrganizationID: binding.Organization, ProjectID: binding.Project, EnvironmentID: binding.Environment}, Resource: binding.Route}

	agents := make([]work.ID, 0, len(backends))
	for _, backend := range backends {
		agents = append(agents, backend.agent)
	}
	slices.SortFunc(agents, func(a, b work.ID) int { return slices.Compare(a[:], b[:]) })
	for _, agent := range slices.Compact(agents) {
		if err := lockAgentReceipts(ctx, tx, binding.Organization, agent); err != nil {
			return err
		}
	}
	now := time.Now().UTC()
	for _, backend := range backends {
		review, err := readTransitionBackend(ctx, tx, request, binding.Group, backend.Endpoint)
		if err != nil {
			return fmt.Errorf("could not verify the route workload: %w", err)
		}
		if review.Agent != backend.agent {
			return errcode.RUN002
		}
		backend.Review = review
		if err := verify(backend, now); err != nil {
			return err
		}
	}
	return nil
}

func unavailableAdoption(expected work.Digest) error {
	if expected != (work.Digest{}) {
		return errcode.RUN002
	}
	return nil
}

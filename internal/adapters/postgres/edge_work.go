package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"time"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type EdgeWork struct {
	Binding        ports.EdgeWorkBinding
	CanonicalInput []byte
	action         string
}

// role is the signing intent role: K Gateway routes go to the cluster connector.
func (e EdgeWork) role() string {
	if e.Binding.Kubernetes {
		return "cluster-connector"
	}
	return "edge"
}

func (e EdgeWork) authorizedAction() string {
	if e.action == "" {
		return "ApplyRoute"
	}
	return e.action
}

type edgeWorkSource struct {
	scope                           [2]pgtype.UUID
	route, group, target, app       pgtype.UUID
	agent                           pgtype.UUID
	host, action, pending, from, to string
	generation, policy              int64
	enrollment                      int64
	credentialExpiry                time.Time
	typedInput                      []byte
}

const approvedEdgeWork = `
SELECT o.project_id,o.environment_id,r.id,r.selected_group_id,t.id,a.id,r.application_id,
       r.host,o.action,coalesce(r.pending_change,''),r.exposure_mode,coalesce(r.pending_exposure_mode,''),r.route_generation::bigint,
       o.policy_generation::bigint,a.enrollment_generation::bigint,
       least(coalesce(s.expires_at,k.expires_at), c.expires_at),p.typed_input
FROM operations o
JOIN organizations org ON org.id=o.org_id
JOIN installations i ON i.id=$3
JOIN change_plans p ON (p.org_id,p.id,p.plan_digest)=(o.org_id,o.plan_id,o.plan_digest)
JOIN operation_authorizations g ON (g.org_id,g.operation_id)=(o.org_id,o.id)
JOIN memberships m ON (m.org_id,m.user_id)=(g.org_id,g.principal_user_id)
JOIN users u ON u.id=m.user_id
LEFT JOIN human_sessions s ON (s.id,s.user_id)=(g.principal_session_id,u.id)
LEFT JOIN api_tokens k ON (k.org_id,k.id,k.issued_by)=(g.org_id,g.principal_token_id,u.id)
JOIN environments env ON (env.org_id,env.project_id,env.id)=(o.org_id,o.project_id,o.environment_id)
JOIN routes r ON (r.org_id,r.project_id,r.environment_id,r.id)=(o.org_id,o.project_id,o.environment_id,o.subject_id)
JOIN placement_groups pg ON (pg.org_id,pg.id)=(r.org_id,r.selected_group_id)
JOIN targets t ON (t.org_id,t.server_id)=(pg.org_id,pg.edge_server_id)
JOIN placement_group_targets gt ON (gt.org_id,gt.group_id,gt.target_id)=(r.org_id,r.selected_group_id,t.id)
JOIN servers v ON (v.org_id,v.id)=(t.org_id,t.server_id)
JOIN agents a ON (a.org_id,a.target_id)=(t.org_id,t.id)
JOIN LATERAL (
  SELECT expires_at FROM agent_certificates
  WHERE org_id=a.org_id AND agent_id=a.id AND enrollment_generation=a.enrollment_generation
    AND trust_generation=a.trust_generation AND revoked_at IS NULL AND issued_at<=clock_timestamp() AND expires_at>clock_timestamp()
  ORDER BY expires_at DESC LIMIT 1
) c ON true
WHERE o.org_id=$1 AND o.id=$2 AND o.trust_generation=$4 AND i.trust_generation=$4
  AND o.scope_kind='environment' AND o.authority='managed' AND o.phase IN ('Queued','Prepare')
  AND o.cancel_requested_at IS NULL AND NOT i.restore_locked AND NOT i.upgrade_failed_locked
  AND i.issuance_lock_reason IS DISTINCT FROM 'cp-history-regressed'
  AND NOT EXISTS (SELECT FROM recovery_states recovery WHERE recovery.stage<>'unlocked')
  AND p.action=o.action AND p.subject_id=o.subject_id
  AND p.phase='Applied' AND (p.org_id,p.project_id,p.environment_id)=(o.org_id,o.project_id,o.environment_id)
  AND p.base_policy_generation=o.policy_generation AND p.trust_generation=o.trust_generation
  AND o.policy_generation=env.policy_generation AND m.revoked_at IS NULL AND u.disabled_at IS NULL
  AND ((s.id=o.authority_ref AND s.id=g.principal_session_id AND p.actor_id=u.id AND s.revoked_at IS NULL
        AND s.credential_generation=u.credential_generation AND s.trust_generation=i.trust_generation AND s.expires_at>clock_timestamp())
       OR (k.id=o.authority_ref AND k.id=g.principal_token_id AND k.id=p.actor_id AND k.revoked_at IS NULL
        AND k.credential_generation=u.credential_generation AND k.trust_generation=i.trust_generation AND k.expires_at>clock_timestamp()
        AND (k.project_id IS NULL OR k.project_id=o.project_id) AND (k.environment_id IS NULL OR k.environment_id=o.environment_id)
        AND (k.application_id IS NULL OR k.application_id=r.application_id) AND 'routes:write'=ANY(k.scope_names)
        AND (k.kind<>'ai' OR (NOT org.ai_write_disabled AND 'routes'=ANY(k.toolsets)))))
  AND (($5=1 AND r.exposure_mode='edge' AND r.dns_mode='manual'
       AND ((o.action='planRouteSet' AND r.pending_operation_id IS NULL)
         OR (o.action='planRouteDelete' AND r.pending_operation_id=o.id AND r.pending_change='delete')))
       OR ($5 IN (2,3,4) AND r.pending_operation_id=o.id AND o.action='planRouteSet' AND r.pending_change='exposure-change')
       OR ($5=2 AND r.pending_operation_id=o.id AND o.action='planRouteDelete' AND r.pending_change='delete'
           AND (r.dns_mode='managed' OR r.exposure_mode='tunnel')))
  AND (o.action<>'planRouteDelete' AND $5<>3
       OR NOT EXISTS (SELECT ` + signedEdgeRouteHistory + `
         AND i.resource_generation<r.route_generation AND i.target_id<>t.id))
  AND (r.pending_change IS DISTINCT FROM 'exposure-change' OR $5<>4
       OR NOT EXISTS (SELECT ` + signedEdgeRouteHistory + `
         AND (i.operation_id,i.resource_generation,i.step_no)=(o.id,r.route_generation,2) AND i.target_id<>t.id))
  AND pg.runtime='docker' AND t.runtime='docker' AND v.decommissioned_at IS NULL
  AND 'edge'=ANY(v.roles) AND 'edge'=ANY(a.approved_roles)
  AND a.approved_at IS NOT NULL AND a.revoked_at IS NULL AND a.trust_generation=i.trust_generation
ORDER BY a.id LIMIT 2`

func bindRoutePrincipal(ctx context.Context, tx pgx.Tx, key ports.StepKey) error {
	var subject string
	err := tx.QueryRow(ctx, `SELECT set_config('app.subject_id',principal_user_id::text,true)
		FROM operation_authorizations WHERE org_id=$1 AND operation_id=$2 AND authority='managed'`,
		postgresID(key.OrganizationID), postgresID(work.ID(key.OperationID))).Scan(&subject)
	if errors.Is(err, pgx.ErrNoRows) {
		return errcode.ROUTE002
	}
	return databaseError("could not bind route approval principal", err)
}

func loadEdgeWorkSource(ctx context.Context, tx pgx.Tx, installation work.ID, key ports.StepKey) (edgeWorkSource, error) {
	if err := bindRoutePrincipal(ctx, tx, key); err != nil {
		return edgeWorkSource{}, err
	}
	return queryEdgeWorkSource(ctx, tx, approvedEdgeWork, "approved edge route", installation, key)
}

// queryEdgeWorkSource reads the one approved route source a route source query
// returns for the step.
func queryEdgeWorkSource(ctx context.Context, tx pgx.Tx, query, label string, installation work.ID, key ports.StepKey) (edgeWorkSource, error) {
	rows, err := tx.Query(ctx, query, postgresID(key.OrganizationID), postgresID(work.ID(key.OperationID)),
		postgresID(installation), signedStepGeneration(uint64(key.TrustGeneration)), signedStepNumber(uint32(key.Step)))
	if err != nil {
		return edgeWorkSource{}, databaseError("could not read "+label, err)
	}
	defer rows.Close()
	source, err := pgx.CollectExactlyOneRow(rows, func(row pgx.CollectableRow) (edgeWorkSource, error) {
		var s edgeWorkSource
		err := row.Scan(&s.scope[0], &s.scope[1], &s.route, &s.group, &s.target, &s.agent, &s.app, &s.host, &s.action,
			&s.pending, &s.from, &s.to, &s.generation, &s.policy, &s.enrollment, &s.credentialExpiry, &s.typedInput)
		return s, err
	})
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, pgx.ErrTooManyRows) {
		return edgeWorkSource{}, errcode.ROUTE002
	}
	return source, databaseError("could not read "+label, err)
}

type approvedEdgeInputs struct {
	RouteExecution ports.RouteExecutionInput `json:"routeExecution"`
	Transition     ports.RouteNetworkInput   `json:"routeTransition"`
	Cleanup        ports.RouteNetworkInput   `json:"routeCleanup"`
}

func (s edgeWorkSource) work(installation work.ID, key ports.StepKey) (EdgeWork, error) {
	var plan approvedEdgeInputs
	if s.generation < 1 || s.generation > math.MaxInt64/8 || s.policy < 1 || s.enrollment < 1 ||
		json.Unmarshal(s.typedInput, &plan) != nil {
		return EdgeWork{}, errcode.ROUTE002
	}
	resource := work.Generation(s.generation)
	generation, profile, remove, raw := edgePathInput(s, key.Step, plan)
	if generation != resource || len(raw) == 0 || len(raw) > 256*1024 || (profile != "edge" && profile != "tunnel") {
		return EdgeWork{}, errcode.ROUTE002
	}
	return EdgeWork{
		Binding: ports.EdgeWorkBinding{
			Installation: installation, Organization: key.OrganizationID, Project: s.scope[0].Bytes, Environment: s.scope[1].Bytes,
			Operation: work.ID(key.OperationID), Route: s.route.Bytes, Group: s.group.Bytes, Target: s.target.Bytes, Agent: s.agent.Bytes,
			Generation: resource, Fence: work.ResourceFence(resource)*8 + work.ResourceFence(key.Step),
			Policy: work.Generation(s.policy), Trust: key.TrustGeneration, Enrollment: work.Generation(s.enrollment),
			Step: key.Step, Host: s.host, Profile: profile, Remove: remove,
		},
		CanonicalInput: raw,
	}, nil
}

func edgePathInput(s edgeWorkSource, step work.StepNumber, plan approvedEdgeInputs) (work.Generation, string, bool, []byte) {
	if step == 1 {
		return plan.RouteExecution.Generation, s.from, s.pending == "delete", plan.RouteExecution.CanonicalInput
	}
	if step == 2 && s.pending == "delete" {
		return plan.Cleanup.Generation, s.from, true, plan.Cleanup.PathWork.Retire
	}
	switch step {
	case 2:
		return plan.Transition.Generation, s.to, false, plan.Transition.PathWork.Prepare
	case 3:
		return plan.Transition.Generation, s.from, true, plan.Transition.PathWork.Retire
	case 4:
		return plan.Transition.Generation, s.to, true, plan.Transition.PathWork.Discard
	default:
		return 0, "", false, nil
	}
}

func directRouteShift(binding ports.EdgeWorkBinding) DockerRouteShift {
	return DockerRouteShift{ID: binding.Route, Group: binding.Group, Target: binding.Target, Agent: binding.Agent,
		Generation: uint64(binding.Generation), Enrollment: uint64(binding.Enrollment), Step: binding.Step,
		Host: binding.Host, Profile: binding.Profile}
}

func (s edgeWorkSource) proposedWork(ctx context.Context, tx pgx.Tx, installation work.ID, key ports.StepKey,
	encode DirectRouteEncoder,
) (EdgeWork, error) {
	edge, err := s.work(installation, key)
	if err != nil {
		return edge, err
	}
	expected, err := adoptedRouteDigest(ctx, tx, key.OrganizationID, directRouteShift(edge.Binding))
	if err != nil {
		return edge, err
	}
	if s.from != edge.Binding.Profile {
		// The destination profile cannot compare the currently served source path.
		if err := unavailableAdoption(expected); err != nil {
			return edge, err
		}
	}
	return bindDirectRouteBackends(ctx, tx, key, edge, expected, encode, nil)
}

func (store *Store) EdgeWork(ctx context.Context, key ports.StepKey, encode DirectRouteEncoder) (*EdgeWork, error) {
	var result *EdgeWork
	err := store.inWorkerTx(ctx, key.OrganizationID, func(tx pgx.Tx, _ *sqlgen.Queries) error {
		var action string
		var terminal bool
		err := tx.QueryRow(ctx, `SELECT action,finished_at IS NOT NULL OR phase IN ('Held','Cancelling') OR cancel_requested_at IS NOT NULL
			FROM operations WHERE org_id=$1 AND id=$2`, postgresID(key.OrganizationID), postgresID(work.ID(key.OperationID))).Scan(&action, &terminal)
		if err != nil {
			return lookupError(err)
		}
		if action != "planRouteSet" && action != "planRouteDelete" {
			return nil
		}
		if terminal {
			return ErrAlreadyDone
		}
		if key.Step < 1 || key.Step > 4 {
			return errcode.ROUTE002
		}
		source, err := loadEdgeWorkSource(ctx, tx, store.installation, key)
		if err != nil {
			return err
		}
		var bound bool
		err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM host_reservations
			WHERE org_id=$1 AND route_id=$2 AND installation_id=$3 AND host=$4 AND reservation_kind='route')`,
			postgresID(key.OrganizationID), source.route, postgresID(store.installation), source.host).Scan(&bound)
		if err != nil {
			return databaseError("could not check edge route ownership", err)
		}
		if !bound {
			return errcode.ROUTE001
		}
		value, err := source.proposedWork(ctx, tx, store.installation, key, encode)
		result = &value
		return err
	})
	return result, err
}

func validEdgeFence(fence ports.LeaseFence) bool {
	return fence.Key.Step >= 1 && fence.Key.Step <= 4 && fence.Attempt > 0 && fence.Attempt <= math.MaxInt32 &&
		fence.Token > 0 && fence.Token <= math.MaxInt64 && fence.WorkDigest != (work.Digest{}) &&
		fence.Key.TrustGeneration > 0 && fence.Key.TrustGeneration <= math.MaxInt64
}

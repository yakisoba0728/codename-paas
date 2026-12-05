package postgres

import (
	"context"
	"encoding/hex"
	"errors"
	"math"
	"time"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// kubernetesClusterVerificationMaxAge matches agentwire.ClusterVerificationMaxAge
// (D-029 interpretation A09).
const kubernetesClusterVerificationMaxAge = 25 * time.Second

// routeGroupsKubernetes reports whether any of the groups runs Kubernetes.
func routeGroupsKubernetes(ctx context.Context, db *tenantTx, groups []work.ID) (bool, error) {
	ids := make([]pgtype.UUID, 0, len(groups))
	for _, id := range groups {
		ids = append(ids, postgresID(id))
	}
	var kubernetes bool
	err := db.raw.QueryRow(ctx, `SELECT EXISTS (SELECT FROM placement_groups
		WHERE org_id=$1 AND id=ANY($2::uuid[]) AND runtime='kubernetes')`, db.org(), ids).Scan(&kubernetes)
	return kubernetes, databaseError("could not read the route group runtime", err)
}

// kubernetesRouteHistory reports whether any route operation of the route has
// a step. A step exists before the signer signs, so this is the conservative
// side of 'signed work may have reached the connector'.
func kubernetesRouteHistory(ctx context.Context, db *tenantTx, route work.ID) (bool, error) {
	var found bool
	err := db.raw.QueryRow(ctx, `SELECT EXISTS (SELECT FROM operations o
		JOIN operation_steps s ON (s.org_id,s.operation_id)=(o.org_id,o.id)
		WHERE o.org_id=$1 AND o.subject_id=$2 AND o.action IN ('planRouteSet','planRouteDelete'))`,
		db.org(), postgresID(route)).Scan(&found)
	return found, databaseError("could not read the route work history", err)
}

type kubernetesRouteCluster struct {
	target                                      work.ID
	namespace, gatewayNamespace, gateway, label string
}

// kubernetesRouteCluster reads the group's only cluster target, its approved
// connector's recent verification and the environment's Gateway binding.
func readKubernetesRouteCluster(ctx context.Context, db *tenantTx, group work.ID) (kubernetesRouteCluster, error) {
	ref := db.session.scope.Ref()
	rows, err := db.raw.Query(ctx, `
SELECT t.id,b.namespace::text,b.gateway_namespace::text,b.gateway_name::text,b.gateway_listener::text,
       a.id IS NOT NULL,p.cluster_verified_at IS NOT NULL
FROM placement_group_targets gt
JOIN targets t ON (t.org_id,t.id)=(gt.org_id,gt.target_id) AND t.runtime='kubernetes'
JOIN clusters cluster ON (cluster.org_id,cluster.id)=(t.org_id,t.cluster_id) AND cluster.decommissioned_at IS NULL
JOIN organizations o ON o.id=t.org_id
JOIN installations i ON i.id=o.installation_id AND i.id=$5
LEFT JOIN cluster_bindings b ON (b.org_id,b.project_id,b.environment_id,b.cluster_id)=(t.org_id,$3,$4,t.cluster_id)
LEFT JOIN agents a ON (a.org_id,a.target_id)=(t.org_id,t.id) AND a.approved_at IS NOT NULL AND a.revoked_at IS NULL
    AND a.approved_roles=ARRAY['cluster-connector']::agent_role[] AND a.trust_generation=i.trust_generation
LEFT JOIN agent_progress_checkpoints p ON (p.org_id,p.agent_id,p.enrollment_generation,p.trust_generation)
    =(a.org_id,a.id,a.enrollment_generation,a.trust_generation)
    AND p.cluster_verified_at>$6 AND p.cluster_binding_capability IS NOT NULL
WHERE (gt.org_id,gt.group_id)=($1,$2) AND gt.runtime='kubernetes'
LIMIT 2`, db.org(), postgresID(group), postgresID(ref.ProjectID), postgresID(ref.EnvironmentID), postgresID(ref.InstallationID),
		timestamp(time.Now().Add(-kubernetesClusterVerificationMaxAge)))
	if err != nil {
		return kubernetesRouteCluster{}, databaseError("could not read the route cluster", err)
	}
	type row struct {
		Target                                         pgtype.UUID
		Namespace, GatewayNamespace, Gateway, Listener pgtype.Text
		Connector, Verified                            bool
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[row])
	if err != nil {
		return kubernetesRouteCluster{}, databaseError("could not read the route cluster", err)
	}
	if len(found) != 1 {
		return kubernetesRouteCluster{}, errcode.RUN002
	}
	r := found[0]
	if !r.Connector || !r.Verified || !r.Namespace.Valid || !r.Listener.Valid || r.Listener.String == "" {
		return kubernetesRouteCluster{}, errcode.RUN002
	}
	return kubernetesRouteCluster{target: r.Target.Bytes, namespace: r.Namespace.String,
		gatewayNamespace: r.GatewayNamespace.String, gateway: r.Gateway.String, label: r.Listener.String}, nil
}

// kubernetesRouteRetired is the retired target rule of 판정 6 for a route
// plan: every target that signed route work for the route reached is retired
// (its connectors are revoked and none is live). Decommissioning the cluster
// first revokes its connectors, so it also covers a decommissioned cluster.
func kubernetesRouteRetired(ctx context.Context, db *tenantTx, route work.ID) (bool, error) {
	var retired bool
	err := db.raw.QueryRow(ctx, `SELECT coalesce((SELECT bool_and(EXISTS (
	SELECT FROM targets t WHERE (t.org_id,t.id)=(i.org_id,i.target_id) AND (`+retiredTarget+`)
))`+signedEdgeRouteHistory+`), false) FROM routes r WHERE r.org_id=$1 AND r.id=$2`,
		db.org(), postgresID(route)).Scan(&retired)
	return retired, databaseError("could not read the route's retired targets", err)
}

// readRetiredKubernetesRouteCluster reads the Gateway binding of the group's
// only cluster target whatever its connector, cluster or verification state.
// A removal toward retired targets signs nothing, so only its plan input needs
// the binding.
func readRetiredKubernetesRouteCluster(ctx context.Context, db *tenantTx, group work.ID) (kubernetesRouteCluster, error) {
	ref := db.session.scope.Ref()
	rows, err := db.raw.Query(ctx, `
SELECT t.id,b.namespace::text,b.gateway_namespace::text,b.gateway_name::text,b.gateway_listener::text
FROM placement_group_targets gt
JOIN targets t ON (t.org_id,t.id)=(gt.org_id,gt.target_id) AND t.runtime='kubernetes'
JOIN cluster_bindings b ON (b.org_id,b.project_id,b.environment_id,b.cluster_id)=(t.org_id,$3,$4,t.cluster_id)
WHERE (gt.org_id,gt.group_id)=($1,$2) AND gt.runtime='kubernetes'
LIMIT 2`, db.org(), postgresID(group), postgresID(ref.ProjectID), postgresID(ref.EnvironmentID))
	if err != nil {
		return kubernetesRouteCluster{}, databaseError("could not read the retired route cluster", err)
	}
	type row struct {
		Target                                         pgtype.UUID
		Namespace, GatewayNamespace, Gateway, Listener pgtype.Text
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[row])
	if err != nil {
		return kubernetesRouteCluster{}, databaseError("could not read the retired route cluster", err)
	}
	if len(found) != 1 || !found[0].Namespace.Valid || !found[0].Listener.Valid || found[0].Listener.String == "" {
		return kubernetesRouteCluster{}, errcode.RUN002
	}
	r := found[0]
	return kubernetesRouteCluster{target: r.Target.Bytes, namespace: r.Namespace.String,
		gatewayNamespace: r.GatewayNamespace.String, gateway: r.Gateway.String, label: r.Listener.String}, nil
}

// kubernetesFirstBinding reports whether the service's placement in the group
// finished its first SHIFT on the cluster target.
func kubernetesFirstBinding(ctx context.Context, db *tenantTx, service pgtype.UUID, group, target work.ID) (bool, error) {
	var bound bool
	err := db.raw.QueryRow(ctx, `SELECT EXISTS (SELECT FROM placements pl
		JOIN release_target_states s ON (s.org_id,s.placement_id)=(pl.org_id,pl.id)
		WHERE pl.org_id=$1 AND pl.service_id=$2 AND pl.group_id=$3 AND pl.archived_at IS NULL
		  AND s.target_id=$4 AND s.serving_revision_id IS NOT NULL)`,
		db.org(), service, postgresID(group), postgresID(target)).Scan(&bound)
	return bound, databaseError("could not read the placement's first binding", err)
}

// kubernetesRouteExecution is R-KR2: the plan of a route on a K group. Every
// refusal is a plan error, never a silent fallback to another path.
func (s EdgeConfiguration) kubernetesRouteExecution(ctx context.Context, db *tenantTx, action model.Action, target work.ID,
	input routeChangeInput, state routePlanState) (*routeExecutionInput, error) {
	row := state.subject
	if row.Generation < 0 || row.Generation >= math.MaxInt64/8 {
		return nil, errcode.ROUTE002
	}
	execution := &routeExecutionInput{Generation: work.Generation(unsignedCounter(row.Generation + 1))}
	binding, issue, err := kubernetesRouteRequest(ctx, db, action, target, input, state)
	if err != nil {
		return nil, err
	}
	if !issue {
		// Nothing reached a connector: the API deletes the route at apply.
		return execution, nil
	}
	if s.KubernetesRouteWork == nil || s.KubernetesRoute == nil {
		return nil, errcode.RUN001
	}
	cluster, err := s.kubernetesRouteTarget(ctx, db, target, state, binding)
	if err != nil {
		return nil, err
	}
	binding.Namespace, binding.GatewayName, binding.GatewayNamespace, binding.GatewayListener =
		cluster.namespace, cluster.gateway, cluster.gatewayNamespace, cluster.label
	execution.CanonicalInput, err = s.KubernetesRouteWork(binding)
	if err != nil {
		return nil, errcode.New(errcode.RUN002, err)
	}
	return execution, nil
}

// kubernetesRouteTarget reads the cluster binding the route work names and
// checks that a live connector can take it.
func (s EdgeConfiguration) kubernetesRouteTarget(ctx context.Context, db *tenantTx, target work.ID, state routePlanState,
	binding runtime.KubernetesRouteWorkInput) (kubernetesRouteCluster, error) {
	if binding.Remove {
		retired, err := kubernetesRouteRetired(ctx, db, target)
		if err != nil {
			return kubernetesRouteCluster{}, err
		}
		if retired {
			// 판정 6 (retired targets, T-KR4): every connector that signed
			// route work reached is revoked, so the removal asks for no
			// signature and needs no live connector, fresh verification or
			// route agreement. The worker closes it without node effect and
			// the finalization audit leaves the HTTPRoute cleanup to the
			// operator.
			return readRetiredKubernetesRouteCluster(ctx, db, binding.Group)
		}
	}
	cluster, err := readKubernetesRouteCluster(ctx, db, binding.Group)
	if err != nil {
		return cluster, err
	}
	if err := s.KubernetesRoute(ctx, ports.KubernetesRouteCapabilityCheck{Scope: db.session.scope.Ref(), Group: binding.Group}); err != nil {
		return cluster, errcode.New(errcode.RUN001, err)
	}
	if !binding.Remove {
		bound, err := kubernetesFirstBinding(ctx, db, state.service, binding.Group, cluster.target)
		if err != nil {
			return cluster, err
		}
		if !bound {
			return cluster, errcode.RUN002
		}
	}
	return cluster, nil
}

// kubernetesRouteRequest checks the requested change and returns the route
// fields it signs. issue is false for a deletion no route work reached.
func kubernetesRouteRequest(ctx context.Context, db *tenantTx, action model.Action, target work.ID, input routeChangeInput,
	state routePlanState) (runtime.KubernetesRouteWorkInput, bool, error) {
	row := state.subject
	binding := runtime.KubernetesRouteWorkInput{Route: target, Group: row.SelectedGroupID.Bytes, Host: row.Host}
	if action == "planRouteDelete" {
		if row.ExposureMode != "edge" || row.DnsMode != "manual" {
			return binding, false, errcode.RUN001
		}
		history, err := kubernetesRouteHistory(ctx, db, target)
		binding.Remove = true
		return binding, history, err
	}
	spec := input.Spec
	switch {
	case spec.Exposure.Mode != "edge", spec.DNS.Mode != "manual":
		return binding, false, errcode.RUN001
	case len(spec.Routing.GroupRefs) != 1:
		return binding, false, errcode.RUN002
	case row.Generation > 0 && (row.SelectedGroupID.Bytes != spec.Routing.GroupRefs[0] ||
		row.ExposureMode != "edge" || row.DnsMode != "manual" || row.RoutingMode != spec.Routing.Mode):
		// 판정 4: a group change is not a K route change.
		return binding, false, errcode.RUN001
	}
	binding.Group, binding.Host, binding.Placement, binding.PortName = spec.Routing.GroupRefs[0], spec.Host, state.service.Bytes, spec.Port
	return binding, true, nil
}

// deleteUnissuedKubernetesRoute removes a K route that no route work ever
// reached, at plan apply. It records the finalization the worker would record,
// so the operation's route step settles as already finalized.
func deleteUnissuedKubernetesRoute(ctx context.Context, db *tenantTx, plan model.ChangePlan, route work.ID) error {
	org, id := db.org(), postgresID(route)
	var operation, actor pgtype.UUID
	err := db.raw.QueryRow(ctx, `SELECT o.id,o.actor_id FROM operations o
		WHERE o.org_id=$1 AND o.plan_id=$2 AND o.action='planRouteDelete' AND o.subject_id=$3`,
		org, postgresID(work.ID(plan.ID)), id).Scan(&operation, &actor)
	if errors.Is(err, pgx.ErrNoRows) {
		return errcode.PLAN003
	}
	if err != nil {
		return databaseError("could not read the route deletion operation", err)
	}
	for _, query := range []string{
		`DELETE FROM route_groups WHERE org_id=$1 AND route_id=$2`,
		`DELETE FROM host_reservations WHERE org_id=$1 AND route_id=$2`,
	} {
		if _, err := db.raw.Exec(ctx, query, org, id); err != nil {
			return databaseError("could not delete the unissued route", err)
		}
	}
	tag, err := db.raw.Exec(ctx, `DELETE FROM routes WHERE org_id=$1 AND id=$2 AND route_generation=$3 AND pending_operation_id IS NULL`,
		org, id, signedStepGeneration(uint64(plan.BaseGeneration)))
	if err != nil {
		return databaseError("could not delete the unissued route", err)
	}
	if tag.RowsAffected() != 1 {
		return errcode.PLAN003
	}
	_, err = db.raw.Exec(ctx, `INSERT INTO audit_events (org_id,public_id,operation_id,subject_actor,request_id,action,result,safe_fields)
		VALUES ($1,gen_random_uuid(),$2,$3,$2,$4,'allowed',jsonb_build_object('routeId',$5::text,'generation',$6::bigint,
			'planDigest',$7::text,'nodeCleanupRequired',false))`,
		org, operation, actor, routeFinalized, route.String(), signedStepGeneration(uint64(plan.BaseGeneration)+1),
		hex.EncodeToString(plan.Digest[:]))
	return databaseError("could not append route finalization audit", err)
}

// routeOnKubernetes reports whether the route plan touches a K group: a
// requested group, or the current group of an existing route.
func routeOnKubernetes(ctx context.Context, db *tenantTx, action model.Action, input routeChangeInput, row sqlgen.RoutePlanSubjectRow) (bool, error) {
	var groups []work.ID
	if action == "planRouteSet" {
		groups = append(groups, input.Spec.Routing.GroupRefs...)
	}
	if row.Generation > 0 {
		groups = append(groups, row.SelectedGroupID.Bytes)
	}
	if len(groups) == 0 {
		return false, nil
	}
	return routeGroupRuntime(ctx, db, groups)
}

// routeGroupRuntime reads the groups' runtime; unit tests without a database
// replace it.
var routeGroupRuntime = routeGroupsKubernetes

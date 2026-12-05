package postgres

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"math"
	"strings"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// K Gateway routes (D-029 supplement) reuse the approved edge route source
// with the group's cluster target and its approved connector in place of the
// Docker edge server. Only step 1 exists: the route resource's ApplyRoute.
var approvedKubernetesRouteWork = kubernetesRouteSource(approvedEdgeWork)

func kubernetesRouteSource(edge string) string {
	replace := func(query, old, new string) string {
		if strings.Count(query, old) != 1 {
			panic("Kubernetes route source no longer matches the edge route source")
		}
		return strings.Replace(query, old, new, 1)
	}
	edge = replace(edge, `JOIN targets t ON (t.org_id,t.server_id)=(pg.org_id,pg.edge_server_id)
JOIN placement_group_targets gt ON (gt.org_id,gt.group_id,gt.target_id)=(r.org_id,r.selected_group_id,t.id)
JOIN servers v ON (v.org_id,v.id)=(t.org_id,t.server_id)`, `JOIN placement_group_targets gt ON (gt.org_id,gt.group_id)=(r.org_id,r.selected_group_id)
JOIN targets t ON (t.org_id,t.id)=(gt.org_id,gt.target_id)
JOIN clusters v ON (v.org_id,v.id)=(t.org_id,t.cluster_id)`)
	return replace(edge, `AND pg.runtime='docker' AND t.runtime='docker' AND v.decommissioned_at IS NULL
  AND 'edge'=ANY(v.roles) AND 'edge'=ANY(a.approved_roles)`, `AND pg.runtime='kubernetes' AND t.runtime='kubernetes' AND gt.runtime='kubernetes' AND v.decommissioned_at IS NULL
  AND a.approved_roles=ARRAY['cluster-connector']::agent_role[]`)
}

// ErrKubernetesRouteCapability reports a connector that has not agreed
// kubernetes-gateway-route. The step fails with E-RUN-001 and is not retried.
var ErrKubernetesRouteCapability = errcode.New(errcode.RUN001, errors.New("cluster connector did not agree kubernetes-gateway-route"))

// kubernetesRouteOperation reports whether the operation's route selects a
// Kubernetes placement group.
func kubernetesRouteOperation(ctx context.Context, tx pgx.Tx, key ports.StepKey) (bool, error) {
	var kubernetes bool
	err := tx.QueryRow(ctx, `SELECT g.runtime='kubernetes' FROM operations o
		JOIN routes r ON (r.org_id,r.id)=(o.org_id,o.subject_id)
		JOIN placement_groups g ON (g.org_id,g.id)=(r.org_id,r.selected_group_id)
		WHERE o.org_id=$1 AND o.id=$2 AND o.action IN ('planRouteSet','planRouteDelete')`,
		postgresID(key.OrganizationID), postgresID(work.ID(key.OperationID))).Scan(&kubernetes)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return kubernetes, databaseError("could not read the route group runtime", err)
}

func loadKubernetesRouteSource(ctx context.Context, tx pgx.Tx, installation work.ID, key ports.StepKey) (edgeWorkSource, error) {
	if key.Step != 1 {
		return edgeWorkSource{}, errcode.ROUTE002
	}
	if err := bindRoutePrincipal(ctx, tx, key); err != nil {
		return edgeWorkSource{}, err
	}
	return queryEdgeWorkSource(ctx, tx, approvedKubernetesRouteWork, "approved Kubernetes route", installation, key)
}

// KubernetesRouteBinding is what the route signs from one cluster_bindings row
// and the route row: the namespace, Gateway and listener, and the placement
// resource with its port name.
type KubernetesRouteBinding struct {
	Input       runtime.KubernetesRouteWorkInput
	Project     work.ID
	Environment work.ID
	Application work.ID
	Cluster     work.ID
	Placements  int
}

func loadKubernetesRouteBinding(ctx context.Context, tx pgx.Tx, org work.ID, source edgeWorkSource) (KubernetesRouteBinding, error) {
	var binding KubernetesRouteBinding
	var namespace, gateway, gatewayNamespace, listener pgtype.Text
	var service, application, cluster pgtype.UUID
	var portName string
	var placements int64
	err := tx.QueryRow(ctx, `
SELECT b.namespace::text,b.gateway_name::text,b.gateway_namespace::text,b.gateway_listener::text,
       r.port_name::text,r.service_id,r.application_id,t.cluster_id,
       (SELECT count(*) FROM placements pl WHERE (pl.org_id,pl.project_id,pl.environment_id,pl.application_id,pl.service_id,pl.group_id)
           =(r.org_id,r.project_id,r.environment_id,r.application_id,r.service_id,r.selected_group_id))
FROM routes r
JOIN targets t ON (t.org_id,t.id)=(r.org_id,$3)
JOIN clusters c ON (c.org_id,c.id)=(t.org_id,t.cluster_id) AND c.decommissioned_at IS NULL
LEFT JOIN cluster_bindings b ON (b.org_id,b.project_id,b.environment_id,b.cluster_id)=(r.org_id,r.project_id,r.environment_id,t.cluster_id)
WHERE (r.org_id,r.id,r.selected_group_id)=($1,$2,$4)`, postgresID(org), source.route, source.target, source.group).Scan(
		&namespace, &gateway, &gatewayNamespace, &listener, &portName, &service, &application, &cluster, &placements)
	if errors.Is(err, pgx.ErrNoRows) {
		return binding, errcode.ROUTE002
	}
	if err != nil {
		return binding, databaseError("could not read the Kubernetes route binding", err)
	}
	if !namespace.Valid || !gateway.Valid || !gatewayNamespace.Valid || !listener.Valid || listener.String == "" {
		return binding, errcode.RUN002
	}
	binding = KubernetesRouteBinding{
		Input: runtime.KubernetesRouteWorkInput{
			Route: source.route.Bytes, Group: source.group.Bytes, Placement: service.Bytes, Host: source.host, PortName: portName,
			Remove: source.pending == "delete", Namespace: namespace.String, GatewayName: gateway.String,
			GatewayNamespace: gatewayNamespace.String, GatewayListener: listener.String,
		},
		Project: source.scope[0].Bytes, Environment: source.scope[1].Bytes, Application: application.Bytes,
		Cluster: cluster.Bytes, Placements: int(placements),
	}
	if binding.Input.Remove {
		binding.Input.Placement, binding.Input.PortName = work.ID{}, ""
	}
	return binding, nil
}

// kubernetesWork binds the approved plan input to the values the database
// holds now. Any change of the cluster binding or the route since the plan
// makes the input differ, and the route is not issued.
func (s edgeWorkSource) kubernetesWork(installation work.ID, key ports.StepKey, binding KubernetesRouteBinding,
	encode runtime.KubernetesRouteWorkEncoder,
) (EdgeWork, error) {
	var plan approvedEdgeInputs
	if s.generation < 1 || s.generation > math.MaxInt64/8 || s.policy < 1 || s.enrollment < 1 || encode == nil ||
		json.Unmarshal(s.typedInput, &plan) != nil || key.Step != 1 {
		return EdgeWork{}, errcode.ROUTE002
	}
	if s.from != "edge" {
		return EdgeWork{}, errcode.RUN001
	}
	if !binding.Input.Remove && binding.Placements != 1 {
		return EdgeWork{}, errcode.RUN002
	}
	resource := work.Generation(s.generation)
	want, err := encode(binding.Input)
	if err != nil || plan.RouteExecution.Generation != resource || !bytes.Equal(want, plan.RouteExecution.CanonicalInput) {
		return EdgeWork{}, errcode.ROUTE002
	}
	return EdgeWork{
		Binding: ports.EdgeWorkBinding{
			Installation: installation, Organization: key.OrganizationID, Project: s.scope[0].Bytes, Environment: s.scope[1].Bytes,
			Operation: work.ID(key.OperationID), Route: s.route.Bytes, Group: s.group.Bytes, Target: s.target.Bytes, Agent: s.agent.Bytes,
			Generation: resource, Fence: work.ResourceFence(resource)*8 + work.ResourceFence(key.Step),
			Policy: work.Generation(s.policy), Trust: key.TrustGeneration, Enrollment: work.Generation(s.enrollment),
			Step: key.Step, Host: s.host, Profile: "gateway", Remove: binding.Input.Remove, Kubernetes: true,
		},
		CanonicalInput: want,
	}, nil
}

func kubernetesRouteAgreed(ctx context.Context, tx pgx.Tx, key ports.StepKey, source edgeWorkSource) (bool, error) {
	return edgeRouteBinding(ctx, tx, key, DockerRouteShift{Agent: source.agent.Bytes, Target: source.target.Bytes,
		Enrollment: unsignedCounter(source.enrollment)})
}

func (store *Store) kubernetesProposedWork(ctx context.Context, tx pgx.Tx, key ports.StepKey,
	encode runtime.KubernetesRouteWorkEncoder,
) (EdgeWork, edgeWorkSource, error) {
	source, err := loadKubernetesRouteSource(ctx, tx, store.installation, key)
	if err != nil {
		return EdgeWork{}, source, err
	}
	agreed, err := kubernetesRouteAgreed(ctx, tx, key, source)
	if err != nil {
		return EdgeWork{}, source, err
	}
	if !agreed {
		return EdgeWork{}, source, ErrKubernetesRouteCapability
	}
	binding, err := loadKubernetesRouteBinding(ctx, tx, key.OrganizationID, source)
	if err != nil {
		return EdgeWork{}, source, err
	}
	value, err := source.kubernetesWork(store.installation, key, binding, encode)
	return value, source, err
}

// KubernetesRouteWork returns the K Gateway route work for a route step, or
// handled=false when the route does not select a Kubernetes group.
func (store *Store) KubernetesRouteWork(ctx context.Context, key ports.StepKey, encode runtime.KubernetesRouteWorkEncoder) (*EdgeWork, bool, error) {
	var result *EdgeWork
	var handled bool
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
		handled, err = kubernetesRouteOperation(ctx, tx, key)
		if err != nil || !handled {
			return err
		}
		if terminal {
			return ErrAlreadyDone
		}
		value, source, err := store.kubernetesProposedWork(ctx, tx, key, encode)
		if err != nil {
			return err
		}
		var bound bool
		err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM host_reservations
			WHERE org_id=$1 AND route_id=$2 AND installation_id=$3 AND host=$4 AND reservation_kind='route')`,
			postgresID(key.OrganizationID), source.route, postgresID(store.installation), source.host).Scan(&bound)
		if err != nil {
			return databaseError("could not check Kubernetes route ownership", err)
		}
		if !bound {
			return errcode.ROUTE001
		}
		result = &value
		return nil
	})
	return result, handled, err
}

// PrepareKubernetesRouteWork records the cluster connector intent after the
// worker derives the same work again under the step lease.
func (store *Store) PrepareKubernetesRouteWork(ctx context.Context, fence ports.LeaseFence, proposed EdgeWork,
	encode runtime.KubernetesRouteWorkEncoder,
) error {
	if !validEdgeFence(fence) || !proposed.Binding.Kubernetes {
		return errcode.REQ006
	}
	return store.inWorkerTx(ctx, fence.Key.OrganizationID, func(tx pgx.Tx, q *sqlgen.Queries) error {
		step, err := store.lockStep(ctx, q, fence.Key)
		if err != nil {
			return err
		}
		if !sameLease(step, fence) || step.AgentID.Bytes != proposed.Binding.Agent || step.TargetID.Bytes != proposed.Binding.Target {
			return ErrFenceLost
		}
		fresh, source, err := store.kubernetesProposedWork(ctx, tx, fence.Key, encode)
		if err != nil {
			return err
		}
		if fresh.Binding != proposed.Binding || !bytes.Equal(fresh.CanonicalInput, proposed.CanonicalInput) {
			return errcode.ROUTE002
		}
		return insertEdgeIntent(ctx, tx, fresh, fence, source.credentialExpiry)
	})
}

// FailKubernetesRouteCapability ends a K route operation whose connector has
// not agreed kubernetes-gateway-route. Nothing was signed for the step, so the
// operation fails with E-RUN-001 instead of waiting for River retries.
func (store *Store) FailKubernetesRouteCapability(ctx context.Context, key ports.StepKey) error {
	return store.inWorkerTx(ctx, key.OrganizationID, func(tx pgx.Tx, q *sqlgen.Queries) error {
		org, operation := postgresID(key.OrganizationID), postgresID(work.ID(key.OperationID))
		tag, err := tx.Exec(ctx, `UPDATE operations o SET phase='Failed',failure_class=$3,retry_at=NULL,finished_at=clock_timestamp()
			WHERE o.org_id=$1 AND o.id=$2 AND o.finished_at IS NULL AND o.phase IN ('Queued','Prepare')
			  AND o.action IN ('planRouteSet','planRouteDelete')
			  AND NOT EXISTS (SELECT FROM step_signing_intents i JOIN signed_envelopes e USING (org_id,operation_id,step_no,sequence_no)
			      WHERE (i.org_id,i.operation_id)=(o.org_id,o.id))`, org, operation, model.FailureResourceUnavailable)
		if err != nil {
			return databaseError("could not fail the Kubernetes route operation", err)
		}
		if tag.RowsAffected() != 1 {
			return ErrAlreadyDone
		}
		_, err = tx.Exec(ctx, `INSERT INTO audit_events (org_id,public_id,operation_id,request_id,action,result,safe_fields)
			SELECT o.org_id,gen_random_uuid(),o.id,o.id,'route.kubernetes-capability','denied',
			       jsonb_build_object('routeId',o.subject_id::text,'code',$3::text,'capability','kubernetes-gateway-route')
			FROM operations o WHERE o.org_id=$1 AND o.id=$2`, org, operation, string(errcode.RUN001))
		return databaseError("could not audit the Kubernetes route capability", err)
	})
}

// KubernetesRouteStep reports whether a leased step is a K Gateway route.
func (store *Store) KubernetesRouteStep(ctx context.Context, installation work.ID, step ports.ApprovedStepRef) (bool, error) {
	var kubernetes bool
	err := store.inTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := sqlgen.New(tx).BindWorkerScope(ctx, sqlgen.BindWorkerScopeParams{
			OrgID: postgresID(step.Key.OrganizationID), InstallationID: postgresID(installation),
		}); err != nil {
			return databaseError("could not bind route signing scope", err)
		}
		var err error
		kubernetes, err = kubernetesRouteOperation(ctx, tx, step.Key)
		return err
	})
	return kubernetes, err
}

// KubernetesRouteEvidence is what the signer checks besides the database rows:
// the session's Gateway binding capability and the placement's first binding.
type KubernetesRouteEvidence struct {
	Binding           KubernetesRouteBinding
	Target, Agent     work.ID
	Trust, Enrollment uint64
	Capability        string
	Key               ports.StepKey
}

// SignKubernetesRouteWork signs a K Gateway route in a signer transaction. The
// signer derives the input again from cluster_bindings and the route row, and
// check verifies the session binding and the placement's first binding.
func (store *Store) SignKubernetesRouteWork(ctx context.Context, installation work.ID, step ports.ApprovedStepRef,
	public [ed25519.PublicKeySize]byte, encode runtime.KubernetesRouteWorkEncoder,
	check func(context.Context, *SigningStepTx, KubernetesRouteEvidence) error, sign func(EdgeSigningIntent) (EdgeSignedIntent, error),
) (ports.SignedEnvelope, error) {
	if store.role != Signer || installation == (work.ID{}) || sign == nil || encode == nil || check == nil ||
		step.Key != step.Fence.Key || !validEdgeFence(step.Fence) || step.Key.Step != 1 {
		return ports.SignedEnvelope{}, errcode.AGENT003
	}
	var result ports.SignedEnvelope
	err := store.inTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if err := lockKubernetesRouteSigning(ctx, tx, installation, step.Key); err != nil {
			return err
		}
		approved, source, binding, err := signableKubernetesRoute(ctx, tx, installation, step.Key, encode)
		if err != nil {
			return err
		}
		if err := lockAgentReceipts(ctx, tx, step.Key.OrganizationID, approved.Binding.Agent); err != nil {
			return err
		}
		stored := approved
		stored.CanonicalInput = nil
		intent, err := loadEdgeSigningIntent(ctx, tx, stored, step.Fence, source.credentialExpiry)
		if err != nil {
			return err
		}
		if !bytes.Equal(intent.Work.CanonicalInput, approved.CanonicalInput) {
			return errcode.AGENT003
		}
		if len(intent.Signature) == 0 {
			if err := checkKubernetesRouteSession(ctx, tx, installation, step.Key, source, binding, check); err != nil {
				return err
			}
		}
		result, err = signEdgeIntent(ctx, tx, intent, public, sign)
		return err
	})
	if err != nil {
		return ports.SignedEnvelope{}, err
	}
	return result, nil
}

func lockKubernetesRouteSigning(ctx context.Context, tx pgx.Tx, installation work.ID, key ports.StepKey) error {
	q := sqlgen.New(tx)
	if err := q.BindWorkerScope(ctx, sqlgen.BindWorkerScopeParams{
		OrgID: postgresID(key.OrganizationID), InstallationID: postgresID(installation),
	}); err != nil {
		return databaseError("could not bind Kubernetes route signing scope", err)
	}
	if err := q.ShareTrustLock(ctx, postgresID(installation)); err != nil {
		return databaseError("could not lock Kubernetes route signing trust", err)
	}
	return lockNodeRevocation(ctx, tx, key.OrganizationID, false)
}

// signableKubernetesRoute derives the route work again in the signer
// transaction, under the route generation lock.
func signableKubernetesRoute(ctx context.Context, tx pgx.Tx, installation work.ID, key ports.StepKey,
	encode runtime.KubernetesRouteWorkEncoder,
) (EdgeWork, edgeWorkSource, KubernetesRouteBinding, error) {
	source, err := loadKubernetesRouteSource(ctx, tx, installation, key)
	if err != nil {
		return EdgeWork{}, source, KubernetesRouteBinding{}, err
	}
	if err := lockRouteGeneration(ctx, tx, key.OrganizationID, source.route.Bytes); err != nil {
		return EdgeWork{}, source, KubernetesRouteBinding{}, err
	}
	agreed, err := kubernetesRouteAgreed(ctx, tx, key, source)
	if err != nil {
		return EdgeWork{}, source, KubernetesRouteBinding{}, err
	}
	if !agreed {
		return EdgeWork{}, source, KubernetesRouteBinding{}, ErrKubernetesRouteCapability
	}
	binding, err := loadKubernetesRouteBinding(ctx, tx, key.OrganizationID, source)
	if err != nil {
		return EdgeWork{}, source, binding, err
	}
	approved, err := source.kubernetesWork(installation, key, binding, encode)
	if err != nil {
		return EdgeWork{}, source, binding, errcode.AGENT003
	}
	return approved, source, binding, nil
}

// checkKubernetesRouteSession hands the signer's check the session's tested
// Gateway binding with the derived route.
func checkKubernetesRouteSession(ctx context.Context, tx pgx.Tx, installation work.ID, key ports.StepKey, source edgeWorkSource,
	binding KubernetesRouteBinding, check func(context.Context, *SigningStepTx, KubernetesRouteEvidence) error,
) error {
	var capability string
	err := tx.QueryRow(ctx, `SELECT coalesce(cp.cluster_binding_capability,'') FROM agent_progress_checkpoints cp
		WHERE (cp.org_id,cp.agent_id,cp.enrollment_generation,cp.trust_generation)=($1,$2,$3,$4)`,
		postgresID(key.OrganizationID), source.agent, source.enrollment, signedStepGeneration(uint64(key.TrustGeneration))).Scan(&capability)
	if err != nil {
		return rowError("could not read the connector binding capability", err)
	}
	stepTx := &SigningStepTx{tx: tx, installation: installation, key: key}
	return check(ctx, stepTx, KubernetesRouteEvidence{Binding: binding, Target: source.target.Bytes, Agent: source.agent.Bytes,
		Trust: uint64(key.TrustGeneration), Enrollment: unsignedCounter(source.enrollment), Capability: capability, Key: key})
}

// KubernetesRouteAgreed answers the API's plan check: the group has exactly one
// cluster target with one approved connector, and that connector's current
// session agreed kubernetes-gateway-route.
func (store *Store) KubernetesRouteAgreed(ctx context.Context, request ports.KubernetesRouteCapabilityCheck) (bool, error) {
	scope := request.Scope
	if store.role != Signer || request.Group == (work.ID{}) || scope.OrganizationID == (work.ID{}) {
		return false, errcode.RUN001
	}
	var agreed bool
	err := store.inTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := sqlgen.New(tx).BindWorkerScope(ctx, sqlgen.BindWorkerScopeParams{
			OrgID: postgresID(scope.OrganizationID), InstallationID: postgresID(scope.InstallationID),
		}); err != nil {
			return databaseError("could not bind the route capability check", err)
		}
		var connectors, capable int64
		err := tx.QueryRow(ctx, `
SELECT count(*),count(*) FILTER (WHERE cp.edge_route_binding_capable)
FROM placement_group_targets gt
JOIN targets t ON (t.org_id,t.id)=(gt.org_id,gt.target_id) AND t.runtime='kubernetes'
JOIN agents a ON (a.org_id,a.target_id)=(t.org_id,t.id) AND a.approved_at IS NOT NULL AND a.revoked_at IS NULL
    AND a.approved_roles=ARRAY['cluster-connector']::agent_role[]
LEFT JOIN agent_progress_checkpoints cp ON (cp.org_id,cp.agent_id,cp.enrollment_generation,cp.trust_generation)
    =(a.org_id,a.id,a.enrollment_generation,a.trust_generation)
WHERE (gt.org_id,gt.group_id)=($1,$2) AND gt.runtime='kubernetes'`,
			postgresID(scope.OrganizationID), postgresID(request.Group)).Scan(&connectors, &capable)
		agreed = connectors == 1 && capable == 1
		return databaseError("could not read the route capability", err)
	})
	return agreed, err
}

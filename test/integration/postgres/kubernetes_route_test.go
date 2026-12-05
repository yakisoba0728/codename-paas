//go:build integration

package postgres_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/signing"
	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/cp/signer"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

const (
	kRouteGroup   = "00000000-0000-4000-8000-0000000001c3"
	kRouteCluster = "00000000-0000-4000-8000-0000000001c0"
	kRouteUser    = "00000000-0000-4000-8000-0000000000a1"
	kRouteSession = "00000000-0000-4000-8000-0000000000df"
	kRouteProject = "00000000-0000-4000-8000-0000000000a2"
	kRouteEnv     = "00000000-0000-4000-8000-0000000000a3"
)

// kubernetesRouteLab runs the K Gateway route SQL of every role against the
// connector ledger: the API plan, the worker proposal, the signer transaction
// and the deletion paths.
type kubernetesRouteLab struct {
	*connectorLedger
	api        *postgres.Store
	edge       postgres.EdgeConfiguration
	scope      model.TenantScope
	session    work.ID
	capability string
	key        *signing.Ed25519
}

func newKubernetesRouteLab(t *testing.T) *kubernetesRouteLab {
	t.Helper()
	ledger := newConnectorLedger(t)
	lab := &kubernetesRouteLab{connectorLedger: ledger, session: newFixtureID(t)}
	var err error
	lab.api, err = postgres.Open(ledger.ctx, ledger.dsns["api"], postgres.API, 2)
	require(t, err)
	t.Cleanup(lab.api.Close)
	key := secretvalue.New(make([]byte, 32))
	t.Cleanup(key.Destroy)
	identity, err := postgres.NewIdentityStore(lab.api, ledger.installation, key)
	require(t, err)
	lab.edge = postgres.EdgeConfiguration{Plans: postgres.NewPlanStore(identity, nil),
		KubernetesRouteWork: agentwire.EncodeKubernetesRouteWork,
		KubernetesRoute: func(ctx context.Context, request ports.KubernetesRouteCapabilityCheck) error {
			agreed, err := ledger.signer.KubernetesRouteAgreed(ctx, request)
			if err == nil && !agreed {
				err = cpipc.ErrDenied
			}
			return err
		}}
	principal, err := model.NewSubject(model.SubjectID(mustID(t, kRouteUser)), model.SubjectHuman)
	require(t, err)
	lab.scope, err = model.NewTenantScope(principal, work.ScopeEnvironment, model.ScopeRef{InstallationID: ledger.installation,
		OrganizationID: ledger.org, ProjectID: mustID(t, kRouteProject), EnvironmentID: mustID(t, kRouteEnv)})
	require(t, err)
	lab.capability = agentwire.GatewayBindingCapability(ledger.org, mustID(t, connectorTarget), "ledger-workload", "ledger-gateway",
		"r3b-gateway", "websecure")
	seed := make([]byte, 32)
	seed[0] = 0x4b
	lab.key, err = signing.NewEd25519(seed)
	require(t, err)
	public := lab.key.PublicKey()
	lab.exec(`INSERT INTO codename.trust_keys(installation_id,key_id,purpose,trust_generation,public_key,not_before,expires_at)
VALUES ($1,'k-route','work-signing',1,$2,now()-interval '1 minute',now()+interval '1 hour')`, observationInstallation, public[:])
	lab.admit(true, lab.capability)
	// The placement's first SHIFT finished on the cluster target.
	lab.exec(`INSERT INTO codename.release_target_states (org_id,project_id,environment_id,application_id,release_id,placement_id,target_id,
serving_revision_id,phase,observed_generation,observed_at)
SELECT org_id,project_id,environment_id,application_id,id,$1,$2,revision_id,'Ready',1,now() FROM codename.releases WHERE revision_id=$3`,
		connectorPlacement, connectorTarget, ledgerRevision)
	return lab
}

// admit opens a connector session that verified the cluster binding, with or
// without the kubernetes-gateway-route agreement.
func (lab *kubernetesRouteLab) admit(routes bool, capability string) {
	lab.t.Helper()
	scope := postgres.AgentScope{Installation: lab.installation, Org: lab.org, Agent: mustID(lab.t, connectorAgent)}
	lab.session = newFixtureID(lab.t)
	require(lab.t, lab.signer.InAgentTx(lab.ctx, scope, false, func(tx *postgres.AgentTx) error {
		if err := tx.SaveCheckpoint(lab.ctx, postgres.AgentIdentityRow{Trust: 1, Enrollment: 2},
			postgres.AgentCheckpointRow{Instance: newFixtureID(lab.t), Session: lab.session}); err != nil {
			return err
		}
		if err := tx.ConfirmClusterBinding(lab.ctx, lab.session, capability); err != nil {
			return err
		}
		if err := tx.ConfirmEdgeRouteBinding(lab.ctx, lab.session, routes); err != nil {
			return err
		}
		if err := tx.ConfirmWorkloadCapabilities(lab.ctx, lab.session, false, true, false); err != nil {
			return err
		}
		if err := tx.RecordWorkloadLease(lab.ctx, lab.session, time.Now().Add(time.Hour)); err != nil {
			return err
		}
		return tx.RecordClusterVerification(lab.ctx, lab.session, 1, time.Now(), true)
	}))
}

func (lab *kubernetesRouteLab) seedRoute(route work.ID, name, host string) {
	lab.t.Helper()
	lab.exec(`WITH reserved AS (
    INSERT INTO codename.host_reservations(host, installation_id, org_id, route_id, reservation_kind, reservation_generation)
    VALUES ($1,$2,$3,$4,'route',1)
)
INSERT INTO codename.routes(org_id,project_id,environment_id,application_id,service_id,id,name,host,port_name,
    exposure_mode,dns_mode,routing_mode,selected_group_id)
SELECT org_id,project_id,environment_id,application_id,service_id,$4,$5,$1,'http','edge','manual','single',group_id
FROM codename.placements WHERE id=$6`, host, observationInstallation, observationOrg, route, name, connectorPlacement)
}

func kRouteRequest(name, host string, generation int, change func(map[string]any)) map[string]any {
	spec := map[string]any{"host": host, "applicationRef": connectorApp, "service": "web", "port": "http",
		"exposure": map[string]any{"mode": "edge"}, "dns": map[string]any{"mode": "manual"},
		"routing": map[string]any{"mode": "single", "groupRefs": []string{kRouteGroup}}}
	if change != nil {
		change(spec)
	}
	return map[string]any{"name": name, "baseGeneration": generation, "spec": spec}
}

type kRouteExecution struct {
	Generation     uint64 `json:"generation"`
	CanonicalInput []byte `json:"canonicalInput"`
}

// prepare runs the API's route plan input step.
func (lab *kubernetesRouteLab) prepare(action model.Action, route work.ID, request any) (json.RawMessage, kRouteExecution, error) {
	var typed json.RawMessage
	err := lab.api.InTenantTx(lab.ctx, lab.scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		fields, err := lab.edge.PrepareRouteInput(ctx, tx, action, route, request)
		if err != nil {
			return err
		}
		typed, err = json.Marshal(fields)
		return err
	})
	var plan struct {
		RouteExecution *kRouteExecution `json:"routeExecution"`
	}
	if err == nil {
		require(lab.t, json.Unmarshal(typed, &plan))
		if plan.RouteExecution == nil {
			lab.t.Fatalf("a K route plan has no route execution: %s", typed)
		}
		return typed, *plan.RouteExecution, nil
	}
	return nil, kRouteExecution{}, err
}

// approve stores an applied plan and its queued operation, as the API apply
// does, and returns the operation.
func (lab *kubernetesRouteLab) approve(action model.Action, route work.ID, typed json.RawMessage, base int) (work.ID, work.ID) {
	lab.t.Helper()
	plan, operation := newFixtureID(lab.t), newFixtureID(lab.t)
	lab.exec(`INSERT INTO codename.change_plans
(org_id,id,project_id,environment_id,actor_id,actor_kind,action,subject_kind,subject_id,input_digest,diff_digest,plan_digest,
typed_input,sanitized_diff,base_generation,base_policy_generation,trust_generation,risk_level,impact,change_count,phase,expires_at)
SELECT p.org_id,$1::uuid,p.project_id,p.environment_id,p.actor_id,p.actor_kind,$2,'Route',$3::uuid,p.input_digest,p.diff_digest,
sha256(convert_to($7::text,'UTF8')),$4::jsonb,'[]',$5,p.base_policy_generation,p.trust_generation,'change','rolling',1,'Applied',p.expires_at
FROM codename.change_plans p WHERE p.id=$6`, plan, string(action), route, string(typed), base, ledgerPlan, plan.String())
	lab.exec(`INSERT INTO codename.plan_index VALUES ($1,$2)`, plan, observationOrg)
	lab.exec(`INSERT INTO codename.operations (org_id,id,project_id,environment_id,plan_id,plan_digest,actor_id,subject_kind,subject_id,action,
scope_kind,authority,authority_ref,trust_generation,policy_generation)
SELECT org_id,$1,project_id,environment_id,id,plan_digest,actor_id,subject_kind,subject_id,action,'environment','managed',$2,1,1
FROM codename.change_plans WHERE id=$3`, operation, kRouteSession, plan)
	lab.exec(`INSERT INTO codename.operation_index(id,org_id) VALUES ($1,$2)`, operation, observationOrg)
	lab.exec(`INSERT INTO codename.operation_authorizations (org_id,operation_id,policy_generation,subject_id,authorized_by,plan_digest,authority,
principal_user_id,principal_session_id)
SELECT org_id,id,1,subject_id,actor_id,plan_digest,'managed',actor_id,$2 FROM codename.operations WHERE id=$1`, operation, kRouteSession)
	return plan, operation
}

func (lab *kubernetesRouteLab) key1(operation work.ID) ports.StepKey {
	return ports.StepKey{OrganizationID: lab.org, OperationID: ports.OperationID(operation), Step: 1, HolderID: lab.holder, TrustGeneration: 1}
}

// lease runs the worker's K route proposal up to the recorded intent.
func (lab *kubernetesRouteLab) lease(key ports.StepKey) (postgres.EdgeWork, ports.LeaseFence) {
	lab.t.Helper()
	proposed, handled, err := lab.worker.KubernetesRouteWork(lab.ctx, key, agentwire.EncodeKubernetesRouteWork)
	require(lab.t, err)
	if !handled || proposed == nil {
		lab.t.Fatal("the worker did not handle a K group route")
	}
	prepared, err := signer.PrepareEdgeWork(proposed.Binding, proposed.CanonicalInput)
	require(lab.t, err)
	require(lab.t, lab.worker.EnsureStep(lab.ctx, key, prepared.Digest(), proposed.Binding.Target, proposed.Binding.Agent))
	fence, err := lab.worker.Acquire(lab.ctx, key)
	require(lab.t, err)
	tampered := *proposed
	tampered.CanonicalInput = append([]byte(nil), proposed.CanonicalInput...)
	tampered.CanonicalInput[len(tampered.CanonicalInput)-1] ^= 1
	if err := lab.worker.PrepareKubernetesRouteWork(lab.ctx, fence, tampered, agentwire.EncodeKubernetesRouteWork); !errors.Is(err, errcode.ROUTE002) {
		lab.t.Fatalf("the worker recorded a K route input the database did not derive: %v", err)
	}
	require(lab.t, lab.worker.PrepareKubernetesRouteWork(lab.ctx, fence, *proposed, agentwire.EncodeKubernetesRouteWork))
	return *proposed, fence
}

func (lab *kubernetesRouteLab) signStore(ref ports.ApprovedStepRef, check func(postgres.KubernetesRouteEvidence) error) error {
	_, err := lab.signer.SignKubernetesRouteWork(lab.ctx, lab.installation, ref, lab.key.PublicKey(), agentwire.EncodeKubernetesRouteWork,
		func(_ context.Context, _ *postgres.SigningStepTx, e postgres.KubernetesRouteEvidence) error {
			return check(e)
		},
		func(i postgres.EdgeSigningIntent) (postgres.EdgeSignedIntent, error) {
			edge, err := signer.PrepareEdgeWork(i.Work.Binding, i.Work.CanonicalInput)
			if err != nil {
				return postgres.EdgeSignedIntent{}, err
			}
			envelope, signature, err := edge.Sign(i.Fence, i.IssuedAt, i.ExpiresAt, i.KeyID, i.Nonce, i.Signature, lab.key)
			return postgres.EdgeSignedIntent{Envelope: envelope, Signature: signature}, err
		})
	return err
}

func (lab *kubernetesRouteLab) count(query string, args ...any) int {
	lab.t.Helper()
	var n int
	require(lab.t, lab.admin.QueryRow(lab.ctx, query, args...).Scan(&n))
	return n
}

// TestKubernetesGatewayRoute covers T-KR4, T-KR5, T-KR6 and T-KR10 on the
// database paths of the API, the worker and the signer.
func TestKubernetesGatewayRoute(t *testing.T) {
	lab := newKubernetesRouteLab(t)
	route, unissued, late := newFixtureID(t), newFixtureID(t), newFixtureID(t)
	lab.seedRoute(route, "k-route", "app.ledger.test")
	lab.seedRoute(unissued, "k-unissued", "unissued.ledger.test")
	lab.seedRoute(late, "k-late", "late.ledger.test")

	t.Run("Plan", func(t *testing.T) { lab.checkPlan(t, route) })
	t.Run("Capability", func(t *testing.T) { lab.checkCapabilityLoss(t, route) })
	t.Run("Sign", func(t *testing.T) { lab.checkSign(t, route) })
	t.Run("ResultUnknown", func(t *testing.T) { lab.checkResultUnknown(t, late) })
	t.Run("UnissuedDelete", func(t *testing.T) { lab.checkUnissuedDelete(t, unissued) })
	t.Run("SignedDelete", func(t *testing.T) { lab.checkSignedDelete(t, route) })
}

func (lab *kubernetesRouteLab) checkPlan(t *testing.T, route work.ID) {
	typed, execution, err := lab.prepare("planRouteSet", route, kRouteRequest("k-route", "app.ledger.test", 1, nil))
	require(t, err)
	input, err := agentwire.DecodeEnvelopeInput(execution.CanonicalInput)
	require(t, err)
	apply := input.GetApplyRoute()
	backends := apply.GetBackends()
	if execution.Generation != 2 || apply.GetRouteId() != route.String() || apply.GetNamespace() != "ledger-workload" ||
		apply.GetGatewayName() != "r3b-gateway" || apply.GetGatewayNamespace() != "ledger-gateway" || apply.GetGatewayListener() != "websecure" ||
		len(backends) != 1 || backends[0].GetUid() != connectorService || backends[0].GetPortName() != "http" || apply.GetRemove() {
		t.Fatalf("K route plan input: %d %v (%s)", execution.Generation, apply, typed)
	}
	for _, tc := range []struct {
		name   string
		setup  func() func()
		change func(map[string]any)
		want   error
	}{
		// T-KR10: a connector without the agreement refuses the plan.
		{"no route agreement", func() func() {
			lab.admit(false, lab.capability)
			return func() { lab.admit(true, lab.capability) }
		}, nil, errcode.RUN001},
		{"stale cluster verification", func() func() {
			lab.exec(`UPDATE codename.agent_progress_checkpoints SET cluster_verified_at=now()-interval '1 minute' WHERE agent_id=$1`, connectorAgent)
			return func() { lab.admit(true, lab.capability) }
		}, nil, errcode.RUN002},
		{"no first binding", func() func() {
			lab.exec(`UPDATE codename.release_target_states SET serving_revision_id=NULL WHERE placement_id=$1`, connectorPlacement)
			return func() {
				lab.exec(`UPDATE codename.release_target_states SET serving_revision_id=$2 WHERE placement_id=$1`, connectorPlacement, ledgerRevision)
			}
		}, nil, errcode.RUN002},
		{"no listener", func() func() {
			lab.exec(`UPDATE codename.cluster_bindings SET gateway_listener=NULL WHERE cluster_id=$1`, kRouteCluster)
			return func() {
				lab.exec(`UPDATE codename.cluster_bindings SET gateway_listener='websecure' WHERE cluster_id=$1`, kRouteCluster)
			}
		}, nil, errcode.RUN002},
		// T-KR2: a port name the service does not declare is refused at plan.
		{"unknown port name", nil, func(spec map[string]any) { spec["port"] = "metrics" }, errcode.RES001},
		// T-KR6: a plan cannot bind another application's placement.
		{"other application", nil, func(spec map[string]any) { spec["applicationRef"] = newFixtureID(t).String() }, errcode.RES001},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.setup != nil {
				defer tc.setup()()
			}
			if _, _, err := lab.prepare("planRouteSet", route, kRouteRequest("k-route", "app.ledger.test", 1, tc.change)); !errors.Is(err, tc.want) {
				t.Fatalf("plan returned %v, want %v", err, tc.want)
			}
		})
	}
	// T-KR5: a host another route reserves is refused at plan.
	reserved := newFixtureID(t)
	if _, _, err := lab.prepare("planRouteSet", reserved, kRouteRequest("k-reserved", "app.ledger.test", 0, nil)); err == nil {
		t.Fatal("a K route plan reserved another route's host")
	}
	if lab.count(`SELECT count(*) FROM codename.step_signing_intents i JOIN codename.routes r ON r.id=i.resource_id WHERE r.host='app.ledger.test'`) != 0 {
		t.Fatal("a refused plan recorded route work")
	}
}

// checkCapabilityLoss is T-KR10 after the plan: the connector drops the
// agreement, and the step fails with E-RUN-001 once, without retries.
func (lab *kubernetesRouteLab) checkCapabilityLoss(t *testing.T, route work.ID) {
	typed, _, err := lab.prepare("planRouteSet", route, kRouteRequest("k-route", "app.ledger.test", 1, nil))
	require(t, err)
	_, operation := lab.approve("planRouteSet", route, typed, 1)
	lab.exec(`UPDATE codename.routes SET route_generation=2 WHERE id=$1`, route)
	lab.admit(false, lab.capability)
	defer lab.admit(true, lab.capability)
	key := lab.key1(operation)
	if _, _, err := lab.worker.KubernetesRouteWork(lab.ctx, key, agentwire.EncodeKubernetesRouteWork); !errors.Is(err, postgres.ErrKubernetesRouteCapability) {
		t.Fatalf("worker proposal without the agreement: %v", err)
	}
	require(t, lab.worker.FailKubernetesRouteCapability(lab.ctx, key))
	if err := lab.worker.FailKubernetesRouteCapability(lab.ctx, key); !errors.Is(err, postgres.ErrAlreadyDone) {
		t.Fatalf("the capability failure ran twice: %v", err)
	}
	if _, _, err := lab.worker.KubernetesRouteWork(lab.ctx, key, agentwire.EncodeKubernetesRouteWork); !errors.Is(err, postgres.ErrAlreadyDone) {
		t.Fatalf("a failed K route stays runnable: %v", err)
	}
	var phase, class string
	require(t, lab.admin.QueryRow(lab.ctx, `SELECT phase::text,failure_class::text FROM codename.operations WHERE id=$1`, operation).Scan(&phase, &class))
	audits := lab.count(`SELECT count(*) FROM codename.audit_events WHERE operation_id=$1 AND action='route.kubernetes-capability'
AND result='denied' AND safe_fields->>'code'='E-RUN-001'`, operation)
	if phase != "Failed" || class != string(model.FailureResourceUnavailable) || audits != 1 ||
		lab.count(`SELECT count(*) FROM codename.step_signing_intents WHERE operation_id=$1`, operation) != 0 {
		t.Fatalf("capability loss: phase=%s class=%s audits=%d", phase, class, audits)
	}
}

// checkSign is T-KR1 and T-KR6 on the signer: it signs only the database
// derivation, for the cluster connector role, after the session evidence.
func (lab *kubernetesRouteLab) checkSign(t *testing.T, route work.ID) {
	base := lab.count(`SELECT route_generation FROM codename.routes WHERE id=$1`, route)
	typed, execution, err := lab.prepare("planRouteSet", route, kRouteRequest("k-route", "app.ledger.test", base, nil))
	require(t, err)
	_, operation := lab.approve("planRouteSet", route, typed, base)
	lab.exec(`UPDATE codename.routes SET route_generation=$2 WHERE id=$1`, route, int64(execution.Generation))
	key := lab.key1(operation)
	proposed, fence := lab.lease(key)
	if !proposed.Binding.Kubernetes || proposed.Binding.Profile != "gateway" || proposed.Binding.Agent != mustID(t, connectorAgent) ||
		proposed.Binding.Target != mustID(t, connectorTarget) || proposed.Binding.Route != route || uint64(proposed.Binding.Generation) != execution.Generation {
		t.Fatalf("worker K route binding: %+v", proposed.Binding)
	}
	ref := ports.ApprovedStepRef{Key: key, Fence: fence}

	// The product signer refuses a session that tested another Gateway binding,
	// and a placement without a verified first SHIFT report.
	product := bootstrap.EdgeSigner{Store: lab.signer, Installation: lab.installation, Key: lab.key}
	lab.admit(true, "another-binding")
	if _, err := product.SignApprovedStep(lab.ctx, ref); !errors.Is(err, cpipc.ErrDenied) || !errors.Is(err, errcode.RUN002) {
		t.Fatalf("signer accepted a session bound to another Gateway: %v", err)
	}
	lab.admit(true, lab.capability)
	if _, err := product.SignApprovedStep(lab.ctx, ref); !errors.Is(err, cpipc.ErrDenied) || !errors.Is(err, errcode.RUN002) {
		t.Fatalf("signer accepted a placement without a verified first binding: %v", err)
	}
	lab.admit(false, lab.capability)
	if err := lab.signStore(ref, func(postgres.KubernetesRouteEvidence) error { return nil }); !errors.Is(err, postgres.ErrKubernetesRouteCapability) {
		t.Fatalf("signer signed for a session without the agreement: %v", err)
	}
	lab.admit(true, lab.capability)
	if n := lab.count(`SELECT count(*) FROM codename.signed_envelopes WHERE operation_id=$1`, operation); n != 0 {
		t.Fatalf("refused K route signatures: %d", n)
	}
	var seen postgres.KubernetesRouteEvidence
	require(t, lab.signStore(ref, func(e postgres.KubernetesRouteEvidence) error {
		seen = e
		return nil
	}))
	if seen.Capability != lab.capability || seen.Binding.Input.Placement != mustID(t, connectorService) || seen.Binding.Placements != 1 ||
		seen.Target != mustID(t, connectorTarget) || seen.Agent != mustID(t, connectorAgent) || seen.Enrollment != 2 {
		t.Fatalf("signer K route evidence: %+v", seen)
	}
	var role, resource string
	require(t, lab.admin.QueryRow(lab.ctx, `SELECT i.role::text,i.resource_id::text FROM codename.step_signing_intents i
JOIN codename.signed_envelopes e USING (org_id,operation_id,step_no,sequence_no) WHERE i.operation_id=$1 AND i.authorized_action='ApplyRoute'`,
		operation).Scan(&role, &resource))
	if role != "cluster-connector" || resource != route.String() {
		t.Fatalf("signed K route intent role=%s resource=%s", role, resource)
	}
	lab.exec(`UPDATE codename.operation_steps SET completed_at=now() WHERE operation_id=$1`, operation)
	lab.exec(`UPDATE codename.operations SET phase='Succeeded',finished_at=now() WHERE id=$1`, operation)
}

// checkUnissuedDelete is T-KR4: a route no route work reached is deleted at
// apply, and the worker settles the operation as already finalized.
func (lab *kubernetesRouteLab) checkUnissuedDelete(t *testing.T, route work.ID) {
	request := map[string]any{"baseGeneration": 1}
	typed, execution, err := lab.prepare("planRouteDelete", route, request)
	require(t, err)
	if execution.Generation != 2 || len(execution.CanonicalInput) != 0 {
		t.Fatalf("unissued K route deletion signs work: %+v", execution)
	}
	plan, operation := lab.approve("planRouteDelete", route, typed, 1)
	handler, ok := lab.edge.Lookup("planRouteDelete")
	if !ok {
		t.Fatal("no route deletion handler")
	}
	digest := sha256.Sum256([]byte(plan.String()))
	require(t, lab.api.InTenantTx(lab.ctx, lab.scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		return handler(ctx, tx, model.ChangePlan{ID: model.PlanID(plan), Scope: lab.scope.Ref(), Action: "planRouteDelete",
			Digest: digest, BaseGeneration: 1})
	}))
	if n := lab.count(`SELECT (SELECT count(*) FROM codename.routes WHERE id=$1)+(SELECT count(*) FROM codename.host_reservations WHERE route_id=$1)`,
		route); n != 0 {
		t.Fatalf("unissued K route deletion left %d rows", n)
	}
	ready, err := lab.worker.ReadyRouteDeletion(lab.ctx, lab.key1(operation))
	require(t, err)
	if ready == nil || ready.Route != route || ready.Generation != 2 {
		t.Fatalf("the deleted route is not ready to settle: %+v", ready)
	}
	require(t, lab.api.FinalizeRoute(lab.ctx, lab.installation, *ready))
	require(t, lab.worker.FinishFinalizedRoute(lab.ctx, lab.key1(operation), *ready))
	if n := lab.count(`SELECT count(*) FROM codename.audit_events WHERE operation_id=$1 AND action='route.approved-finalized'`, operation); n != 1 {
		t.Fatalf("unissued K route deletion has %d finalization audits", n)
	}
	if n := lab.count(`SELECT count(*) FROM codename.step_signing_intents WHERE operation_id=$1`, operation); n != 0 {
		t.Fatal("unissued K route deletion recorded route work")
	}
}

// checkSignedDelete is T-KR4: a route with signed history deletes through a
// signed removal, and only a retired connector lets the API finalize alone.
func (lab *kubernetesRouteLab) checkSignedDelete(t *testing.T, route work.ID) {
	base := lab.count(`SELECT route_generation FROM codename.routes WHERE id=$1`, route)
	typed, execution, err := lab.prepare("planRouteDelete", route, map[string]any{"baseGeneration": base})
	require(t, err)
	input, err := agentwire.DecodeEnvelopeInput(execution.CanonicalInput)
	require(t, err)
	if execution.Generation != uint64(base)+1 || !input.GetApplyRoute().GetRemove() || len(input.GetApplyRoute().GetBackends()) != 0 {
		t.Fatalf("signed K route deletion input: %+v", execution)
	}
	_, operation := lab.approve("planRouteDelete", route, typed, base)
	lab.exec(`UPDATE codename.routes SET route_generation=$3,pending_operation_id=$2,pending_change='delete' WHERE id=$1`,
		route, operation, int64(execution.Generation))
	key := lab.key1(operation)
	if ready, err := lab.worker.ReadyRouteDeletion(lab.ctx, key); err != nil || ready != nil {
		t.Fatalf("a live connector's route was finalized without its removal: %+v %v", ready, err)
	}
	proposed, _, err := lab.worker.KubernetesRouteWork(lab.ctx, key, agentwire.EncodeKubernetesRouteWork)
	require(t, err)
	if proposed == nil || !proposed.Binding.Remove || uint64(proposed.Binding.Generation) != execution.Generation {
		t.Fatalf("K route removal proposal: %+v", proposed)
	}
	// The connector is revoked: every target that signed the route retired.
	lab.exec(`UPDATE codename.agents SET revoked_at=now() WHERE id=$1`, connectorAgent)
	ready, err := lab.worker.ReadyRouteDeletion(lab.ctx, key)
	require(t, err)
	if ready == nil || ready.Route != route || uint64(ready.Generation) != execution.Generation {
		t.Fatalf("a retired connector's route is not ready for the API to finalize: %+v", ready)
	}
	require(t, lab.api.FinalizeRoute(lab.ctx, lab.installation, *ready))
	if n := lab.count(`SELECT count(*) FROM codename.routes WHERE id=$1`, route); n != 0 {
		t.Fatal("the API kept the finalized route")
	}
	if n := lab.count(`SELECT count(*) FROM codename.step_signing_intents WHERE operation_id=$1`, operation); n != 0 {
		t.Fatal("the revoked connector's route deletion signed work")
	}
}

// checkResultUnknown is T-KR11: a signed K route whose lease expires without a
// receipt is held as result-unknown, and that route hold does not block the
// application's next deployment.
func (lab *kubernetesRouteLab) checkResultUnknown(t *testing.T, route work.ID) {
	typed, execution, err := lab.prepare("planRouteSet", route, kRouteRequest("k-late", "late.ledger.test", 1, nil))
	require(t, err)
	_, operation := lab.approve("planRouteSet", route, typed, 1)
	lab.exec(`UPDATE codename.routes SET route_generation=$2 WHERE id=$1`, route, int64(execution.Generation))
	key := lab.key1(operation)
	_, fence := lab.lease(key)
	require(t, lab.signStore(ports.ApprovedStepRef{Key: key, Fence: fence}, func(postgres.KubernetesRouteEvidence) error { return nil }))
	lab.exec(`UPDATE codename.operation_steps SET lease_expires_at=clock_timestamp()-interval '1 second' WHERE operation_id=$1`, operation)
	require(t, lab.worker.HoldUnacknowledged(lab.ctx, lab.org))
	var phase, reason, kind string
	require(t, lab.admin.QueryRow(lab.ctx, `SELECT phase::text,coalesce(reason,''),subject_kind FROM codename.operations WHERE id=$1`, operation).
		Scan(&phase, &reason, &kind))
	if phase != "Held" || reason != "result-unknown" || kind != "Route" {
		t.Fatalf("unacknowledged K route: phase=%s reason=%s subject=%s", phase, reason, kind)
	}
	if _, _, err := lab.worker.KubernetesRouteWork(lab.ctx, key, agentwire.EncodeKubernetesRouteWork); !errors.Is(err, postgres.ErrAlreadyDone) {
		t.Fatalf("a held K route was proposed again: %v", err)
	}
	// The deployment serialization reads only application operations.
	if n := lab.count(`SELECT count(*) FROM codename.operations o WHERE o.finished_at IS NULL AND o.subject_kind='Application'
AND o.subject_id=$1 AND o.id<>$2`, connectorApp, ledgerOperation); n != 0 {
		t.Fatalf("the held K route left %d application operations", n)
	}
}

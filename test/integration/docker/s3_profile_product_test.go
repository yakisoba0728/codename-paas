//go:build integration

package docker_test

import (
	"encoding/json"
	"net/netip"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/signing"
	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/cp/signer"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

func (f *r2Fixture) assertS3ProfileChangeAfterAdoption(successor, adoption string) {
	t := f.t
	t.Helper()
	operation := f.seedS3TunnelRoutePlan(successor)
	install := r2ID(r2Installation)
	worker := must(postgres.OpenWorker(f.ctx, f.dsns["worker"], install, 1, postgres.DefaultLeaseTTL))
	defer worker.Close()
	authority := must(postgres.Open(f.ctx, f.dsns["signer"], postgres.Signer, 1))
	defer authority.Close()
	key := ports.StepKey{OrganizationID: r2ID(r2Org), OperationID: ports.OperationID(r2ID(operation)), Step: 2,
		HolderID: r2ID("00000000-0000-4000-8000-000000000031"), TrustGeneration: 1}
	workItem := must(worker.EdgeWork(f.ctx, key, agentwire.BindApprovedRouteBackends))
	prepared := must(signer.PrepareEdgeWork(workItem.Binding, workItem.CanonicalInput))
	check(t, worker.EnsureStep(f.ctx, key, prepared.Digest(), workItem.Binding.Target, workItem.Binding.Agent))
	lease := must(worker.Acquire(f.ctx, key))
	check(t, worker.PrepareEdgeWork(f.ctx, lease, *workItem, agentwire.BindApprovedRouteBackends))
	edge := bootstrap.EdgeSigner{Store: authority, Installation: install, Key: must(signing.NewEd25519(f.signSeed[:]))}
	_, err := edge.SignApprovedStep(f.ctx, ports.ApprovedStepRef{Key: key, Fence: lease})
	check(t, err)
	var raw []byte
	f.query(`SELECT i.canonical_input FROM step_signing_intents i
JOIN signed_envelopes s USING (org_id,operation_id,step_no,sequence_no)
WHERE i.operation_id=$1 AND i.step_no=2`, &raw, operation)
	route := must(agentwire.DecodeEnvelopeInput(raw)).GetApplyRoute()
	var uses int
	f.query(`SELECT count(*) FROM transition_adoption_uses WHERE adoption_operation_id=$1 AND operation_id=$2`, &uses, adoption, successor)
	if workItem.Binding.Profile != "tunnel" || len(route.GetExpectedRouteTransitionDigest()) != 0 || uses != 1 {
		t.Fatal("the tunnel transition must follow the same-profile successor without reusing the adoption")
	}
	if backends := route.GetBackends(); len(backends) != 1 || backends[0].GetWorkloadTargetId() != r2Target {
		t.Fatal("the signed tunnel route lost the workload backend binding")
	}
}

func (f *r2Fixture) seedS3TunnelRoutePlan(successor string) string {
	f.t.Helper()
	var raw []byte
	var generation work.Generation
	check(f.t, f.admin.QueryRow(f.ctx, `SELECT decode(p.typed_input->'routeExecution'->>'canonicalInput','base64'),r.route_generation
FROM operations o JOIN change_plans p ON (p.org_id,p.id)=(o.org_id,o.plan_id)
JOIN routes r ON (r.org_id,r.id)=(o.org_id,o.subject_id) WHERE o.id=$1`, successor).Scan(&raw, &generation))
	approved := must(agentwire.DecodeEnvelopeInput(raw)).GetApplyRoute()
	input := runtime.RouteWorkInput{Route: r2ID(approved.GetRouteId()), Group: r2ID(approved.GetGroupId()),
		Host: approved.GetHost(), Profile: "tunnel"}
	for _, backend := range approved.GetBackends() {
		input.Backends = append(input.Backends, runtime.RouteWorkBackend{Server: r2ID(backend.GetUid()),
			Address: netip.AddrPortFrom(must(netip.ParseAddr(backend.GetPrivateAddress())), uint16(backend.GetPort()))})
	}
	path := must(agentwire.EncodeRouteWork(input))
	payload := must(json.Marshal(r2Config{"routeTransition": ports.RouteNetworkInput{Generation: generation + 1,
		PathWork: ports.RoutePathWork{Prepare: path}}}))
	// The existing network planner fixture supplies approved path bytes before the worker runs.
	f.seedR4Tunnel(r4EdgeRoute)
	f.connectR4Tunnel(r4EdgeRoute)
	var operation string
	f.query(`WITH plan AS (
    INSERT INTO change_plans(org_id,id,project_id,environment_id,actor_id,actor_kind,action,subject_kind,subject_id,
      input_digest,diff_digest,plan_digest,typed_input,sanitized_diff,base_generation,base_policy_generation,trust_generation,
      risk_level,impact,change_count,phase,expires_at)
    SELECT p.org_id,gen_random_uuid(),p.project_id,p.environment_id,p.actor_id,p.actor_kind,p.action,p.subject_kind,p.subject_id,
      sha256($2::bytea),sha256('[]'),sha256($2::bytea),convert_from($2,'UTF8')::jsonb,'[]',$3,p.base_policy_generation,p.trust_generation,
      p.risk_level,p.impact,1,'Applied',now()+interval '1 minute'
    FROM operations o JOIN change_plans p ON (p.org_id,p.id)=(o.org_id,o.plan_id) WHERE o.id=$1 RETURNING *
), successor AS (
    INSERT INTO operations(org_id,id,project_id,environment_id,plan_id,plan_digest,actor_id,subject_kind,subject_id,
      action,scope_kind,authority,authority_ref,trust_generation,policy_generation)
    SELECT p.org_id,gen_random_uuid(),p.project_id,p.environment_id,p.id,p.plan_digest,p.actor_id,p.subject_kind,p.subject_id,
      p.action,o.scope_kind,o.authority,o.authority_ref,p.trust_generation,p.base_policy_generation
    FROM plan p JOIN operations o ON (o.org_id,o.id)=(p.org_id,$1) RETURNING *
), auth AS (
    INSERT INTO operation_authorizations(org_id,operation_id,policy_generation,subject_id,authorized_by,plan_digest,
      authority,principal_user_id,principal_session_id,principal_token_id)
    SELECT o.org_id,o.id,o.policy_generation,o.subject_id,a.authorized_by,o.plan_digest,o.authority,
      a.principal_user_id,a.principal_session_id,a.principal_token_id
    FROM successor o JOIN operation_authorizations a ON (a.org_id,a.operation_id)=(o.org_id,$1)
)
UPDATE routes r SET route_generation=route_generation+1,pending_operation_id=o.id,
    pending_change='exposure-change',pending_exposure_mode='tunnel',pending_tunnel_id=r.tunnel_id,
    pending_account_id=r.account_id,exposure_mode='edge',tunnel_id=NULL,account_id=NULL
FROM successor o WHERE (r.org_id,r.id)=(o.org_id,o.subject_id)
RETURNING o.id::text`, &operation, successor, payload, generation)
	return operation
}

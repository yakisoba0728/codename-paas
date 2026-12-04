//go:build integration

package docker_test

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"strconv"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/signing"
	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/cp/signer"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

func (f *r2Fixture) assertS3ProfileChangeAfterAdoption(api r4REST, app, successor, adoption string) {
	t := f.t
	t.Helper()
	plan, generation := f.planS3SpecProfileChange(api, app)
	staged := api.apply(plan).Metadata.Uid.String()
	var pending bool
	f.query(`SELECT EXISTS (
SELECT FROM spec_route_work w JOIN routes r ON (r.org_id,r.id)=(w.org_id,w.route_id)
WHERE (w.route_id,w.operation_id,w.route_generation) = ($1,$2,$3)
  AND (r.pending_operation_id,r.route_generation)=(w.operation_id,w.route_generation)
  AND r.pending_change='exposure-change' AND r.pending_exposure_mode='tunnel')`,
		&pending, r4EdgeRoute, staged, generation+1)
	if !pending {
		t.Fatal("the declaration did not stage the profile change after the verified successor")
	}
	// This fixture has no declaration executor. Release its staged change so
	// the direct route fixture below can exercise the signer's tunnel work.
	f.sql(`UPDATE routes SET pending_operation_id=NULL,pending_change=NULL,pending_exposure_mode=NULL,
    pending_tunnel_id=NULL,pending_account_id=NULL WHERE id=$1 AND pending_operation_id=$2`, r4EdgeRoute, staged)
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
    pending_change='exposure-change',pending_exposure_mode='tunnel',pending_tunnel_id=t.id,pending_account_id=t.account_id
FROM successor o,tunnels t WHERE (r.org_id,r.id)=(o.org_id,o.subject_id)
  AND (t.org_id,t.group_id)=(r.org_id,r.selected_group_id)
RETURNING o.id::text`, &operation, successor, payload, generation)
	return operation
}

func (f *r2Fixture) assertS3UnadoptedRouteHeld(api r4REST, app string, edge r4Edge) {
	f.t.Helper()
	const name = "s3-adoption"
	f.sql("UPDATE routes SET name=$1 WHERE id=$2", name, r4EdgeRoute)
	f.assertS3RouteApplyHeld(api, app, edge, "edge", "")
}

func (f *r2Fixture) assertS3ProfileChangeHeld(api r4REST, app string, edge r4Edge, unresolved string) {
	f.t.Helper()
	if unresolved == "" {
		f.seedR4Tunnel(r4EdgeRoute)
		f.connectR4Tunnel(r4EdgeRoute)
		f.sql("UPDATE provider_accounts SET active=true,scope_verified_at=now() WHERE id=(SELECT account_id FROM routes WHERE id=$1)", r4EdgeRoute)
		f.sql("UPDATE routes SET exposure_mode='edge',tunnel_id=NULL,account_id=NULL WHERE id=$1", r4EdgeRoute)
	} else {
		// Keep the committed use and its signed envelope. Hide the terminal
		// report to model an unsettled successor in the signer's ledger.
		f.sql("UPDATE work_receipts SET phase='ResultUnknown' WHERE operation_id=$1 AND phase='Completed'", unresolved)
		defer f.sql("UPDATE work_receipts SET phase='Completed' WHERE operation_id=$1 AND phase='ResultUnknown'", unresolved)
	}
	var tunnel, account string
	check(f.t, f.admin.QueryRow(f.ctx, `SELECT t.id::text,t.account_id::text FROM tunnels t JOIN routes r
ON (r.org_id,r.selected_group_id)=(t.org_id,t.group_id) WHERE r.id=$1`, r4EdgeRoute).Scan(&tunnel, &account))
	plan, _ := f.planS3SpecProfileChange(api, app)
	f.assertS3ProfileApplyHeld(api, edge, plan)
	for _, profile := range []string{"tunnel", "edge"} {
		name := "first-profile-" + profile
		if unresolved != "" {
			name = "unsettled-successor-" + profile
		}
		f.t.Run(name, func(t *testing.T) {
			if profile == "edge" {
				// Reverse the source profile in the fixture while retaining the same adoption.
				f.sql("UPDATE routes SET exposure_mode='tunnel',tunnel_id=$2,account_id=$3 WHERE id=$1", r4EdgeRoute, tunnel, account)
			}
			f.assertS3RouteApplyHeld(api, app, edge, profile, tunnel)
		})
	}
	f.sql("UPDATE routes SET exposure_mode='edge',tunnel_id=NULL,account_id=NULL WHERE id=$1", r4EdgeRoute)
}

func (f *r2Fixture) planS3SpecProfileChange(api r4REST, app string) (server.ChangePlan, uint64) {
	f.t.Helper()
	const name = "s3-adoption"
	var generation uint64
	var group, tunnel string
	check(f.t, f.admin.QueryRow(f.ctx, `SELECT r.route_generation,r.selected_group_id::text,t.id::text
FROM routes r JOIN tunnels t ON (t.org_id,t.group_id)=(r.org_id,r.selected_group_id) WHERE r.id=$1`, r4EdgeRoute).
		Scan(&generation, &group, &tunnel))
	spec := s3DirectRouteRequest(name, app, group, generation)["spec"].(r2Config)
	spec["exposure"] = r2Config{"mode": "tunnel", "tunnelRef": tunnel}
	return api.plan(r4RESTEnv+"/spec/plan", r2Config{
		"documents": []r2Config{{"apiVersion": "codename.example/v1alpha1", "kind": "Route",
			"metadata": r2Config{"name": name}, "spec": spec}},
		"baseGenerations": map[string]uint64{"Route/" + name: generation},
	}), generation
}

func (f *r2Fixture) assertS3RouteApplyHeld(api r4REST, app string, edge r4Edge, profile, tunnel string) {
	f.t.Helper()
	var generation uint64
	var group string
	check(f.t, f.admin.QueryRow(f.ctx, "SELECT route_generation,selected_group_id::text FROM routes WHERE id=$1", r4EdgeRoute).
		Scan(&generation, &group))
	request := s3DirectRouteRequest("s3-adoption", app, group, generation)
	if profile == "tunnel" {
		request["spec"].(r2Config)["exposure"] = r2Config{"mode": "tunnel", "tunnelRef": tunnel}
	}
	f.assertS3ProfileApplyHeld(api, edge, api.plan(r4RESTEnv+"/routes/plan", request))
}

func (f *r2Fixture) assertS3ProfileApplyHeld(api r4REST, edge r4Edge, plan server.ChangePlan) {
	f.t.Helper()
	snapshot := func() string {
		var result string
		f.query(`SELECT jsonb_build_object('route',to_jsonb(r),'fences',(
    SELECT jsonb_agg(to_jsonb(f) ORDER BY f.target_id) FROM resource_fences f WHERE (f.org_id,f.resource_id)=(r.org_id,r.id)
),'planPhase',(SELECT phase FROM change_plans WHERE id=$2),
 'operation',(SELECT count(*) FROM operations WHERE plan_id=$2),
 'outbox',(SELECT count(*) FROM outbox b JOIN operations o ON (o.org_id,o.id)=(b.org_id,b.operation_id) WHERE o.plan_id=$2),
 'providerAttempts',(SELECT count(*) FROM operation_steps s JOIN operations o USING(org_id)
   WHERE (o.id,o.plan_id)=(s.operation_id,$2) AND s.provider_attempt IS NOT NULL))::text
FROM routes r WHERE r.id=$1`, &result, r4EdgeRoute, plan.Metadata.Uid.String())
		return result
	}
	before := snapshot()
	var denied server.Problem
	api.call(http.MethodPost, s3ApplyPath(plan), r2Config{}, strconv.Quote(plan.Status.Digest), http.StatusUnprocessableEntity, &denied)
	if denied.Code != "E-RUN-002" || snapshot() != before {
		f.t.Fatalf("the route apply did not hold before staging or authorizing provider calls: %s", denied.Code)
	}
	if status, err := edge.status(f.ctx, r4EdgeHost); err != nil || status != http.StatusOK {
		f.t.Fatalf("blocked apply disturbed the serving route: status=%d err=%v", status, err)
	}
}

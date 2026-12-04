//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/client/cli"
	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/trust"
	client "github.com/codename-dev/codename/internal/gen/openapi/client"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

type fleetFixture struct {
	*apiFixture
	admin      *pgx.Conn
	ctx        context.Context
	backend    *postgres.IdentityStore
	auth       *identity.Service
	scope      model.TenantScope
	session    ports.HumanSession
	clock      *testClock
	human, pat string
	otherOrg   work.ID
	gatewayDSN string
	signerDSN  string
}

type fleetIDs struct {
	server, target, agent, enrollment, project, environment, application, group, assignment work.ID
}

func (f fleetFixture) seed(t *testing.T) fleetIDs {
	t.Helper()
	ids := fleetIDs{server: newFixtureID(t), target: newFixtureID(t), agent: newFixtureID(t), enrollment: newFixtureID(t),
		application: newFixtureID(t), group: newFixtureID(t), assignment: newFixtureID(t)}
	require(t, f.admin.QueryRow(f.ctx, `SELECT project_id::text, environment_id::text FROM codename.applications
		WHERE org_id=$1 AND name='scoped-ci'`, f.org.String()).Scan((*stringID)(&ids.project), (*stringID)(&ids.environment)))

	org, srv, target, agent := f.org.String(), ids.server.String(), ids.target.String(), ids.agent.String()
	project, env, app, group := ids.project.String(), ids.environment.String(), ids.application.String(), ids.group.String()
	service, placement, reservation := newFixtureID(t).String(), newFixtureID(t).String(), newFixtureID(t).String()
	steps := []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO codename.servers(org_id,id,name,roles,network_provider,private_address,labels)
		  VALUES($1,$2,'fleet-seed','{workload,edge}','byo','10.2.3.4','{"zone":"east"}')`, []any{org, srv}},
		{`INSERT INTO codename.servers(org_id,id,name,roles,network_provider)
		  VALUES($1,$2,'fleet-hidden','{workload}','byo')`, []any{f.otherOrg.String(), srv}},
		{`INSERT INTO codename.targets(org_id,id,runtime,server_id,capabilities)
		  VALUES($1,$2,'docker',$3,'{"Runtime":1,"Version":"28.0"}')`, []any{org, target, srv}},
		{`INSERT INTO codename.agents(org_id,id,target_id,approved_roles,public_key_fingerprint,delivery_public_key,enrollment_generation,trust_generation,approved_at,last_seen_at)
		  VALUES($1,$2,$3,'{workload}',sha256('agent'),sha256('delivery'),1,1,now(),now())`, []any{org, agent, target}},
		{`INSERT INTO codename.enrollments(org_id,id,target_id,requested_roles,token_mac,consumed_at,csr_fingerprint,csr_der,delivery_public_key,trust_generation,expires_at,phase)
		  VALUES($1,$2,$3,'{workload}',sha256('enrollment'),now(),sha256('fleet-csr'),'fleet-csr'::bytea,sha256('fleet-enrollment-delivery'),1,now()+interval '1 hour','Pending')`, []any{org, ids.enrollment.String(), target}},
		{`INSERT INTO codename.placement_groups(org_id,id,name,runtime) VALUES($1,$2,'fleet-group','docker')`, []any{org, group}},
		{`INSERT INTO codename.placement_group_targets(org_id,group_id,target_id,runtime) VALUES($1,$2,$3,'docker')`, []any{org, group, target}},
		{`INSERT INTO codename.placement_group_grants(org_id,project_id,environment_id,group_id) VALUES($1,$2,$3,$4)`, []any{org, project, env, group}},
		{`INSERT INTO codename.applications(org_id,project_id,environment_id,id,name,spec_digest,spec)
		  VALUES($1,$2,$3,$4,'fleet-app',sha256('fleet-app'),'{}')`, []any{org, project, env, app}},
		{`INSERT INTO codename.services(org_id,project_id,environment_id,application_id,id,name,availability,spec)
		  VALUES($1,$2,$3,$4,$5,'web','replicated','{}')`, []any{org, project, env, app, service}},
		{`INSERT INTO codename.placements(org_id,project_id,environment_id,application_id,id,service_id,group_id,name,desired_replicas)
		  VALUES($1,$2,$3,$4,$5,$6,$7,'fleet-placement',1)`, []any{org, project, env, app, placement, service, group}},
		{`INSERT INTO codename.runtime_reservations(org_id,target_id,id,cpu_millicores,memory_bytes) VALUES($1,$2,$3,250,1024)`, []any{org, target, reservation}},
		{`INSERT INTO codename.assignments(org_id,project_id,environment_id,application_id,id,placement_id,group_id,slot,server_id,target_id,reservation_id)
		  VALUES($1,$2,$3,$4,$5,$6,$7,1,$8,$9,$10)`, []any{org, project, env, app, ids.assignment.String(), placement, group, srv, target, reservation}},
	}
	for _, step := range steps {
		_, err := f.admin.Exec(f.ctx, step.sql, step.args...)
		require(t, err)
	}
	return ids
}

func (f fleetFixture) run(t *testing.T) {
	t.Helper()
	ids := f.seed(t)
	org := "/api/v1/organizations/" + f.org.String()
	env := org + "/projects/" + ids.project.String() + "/environments/" + ids.environment.String()
	var cluster, added work.ID
	t.Run("Plans", func(t *testing.T) {
		_, err := f.admin.Exec(f.ctx, `DELETE FROM codename.dispatch_organizations WHERE org_id=$1`, f.org.String())
		require(t, err)
		cluster, added = f.checkPlans(t, ids, org)
		var scheduled bool
		require(t, f.admin.QueryRow(f.ctx, `SELECT EXISTS (SELECT FROM codename.dispatch_organizations WHERE org_id=$1)`,
			f.org.String()).Scan(&scheduled))
		if !scheduled {
			t.Fatal("cluster connection did not schedule the worker inbox")
		}
	})
	t.Run("Inventory", func(t *testing.T) {
		f.checkInventory(t, ids, cluster, org, env)
	})
	t.Run("Explain", func(t *testing.T) {
		f.checkExplanation(t, ids, env)
		f.checkKubernetesExplanation(t, ids, cluster, env)
	})
	t.Run("ApproveEnrollment", func(t *testing.T) {
		f.checkEnrollmentApproval(t, ids, org)
	})
	t.Run("ApplyRemove", func(t *testing.T) {
		f.checkRemoval(t, org, added)
	})
	t.Run("PlanApproval", func(t *testing.T) {
		f.checkFleetPlanApproval(t, org)
	})
	t.Run("CLI", func(t *testing.T) {
		f.checkFleetCLI(t, ids.server)
	})
	t.Run("QuarantineApproval", func(t *testing.T) {
		f.checkQuarantineApproval(t, ids, org)
		t.Run("ExpiredReturn", func(t *testing.T) { f.checkQuarantinedEnrollment(t, ids, org) })
	})
}

func (f fleetFixture) checkInventory(t *testing.T, ids fleetIDs, cluster work.ID, org, env string) {
	t.Helper()
	paths := []struct {
		path   string
		id     work.ID
		filter string
	}{
		{org + "/servers", ids.server, "&runtime=docker&role=workload"},
		{org + "/clusters", cluster, ""},
		{org + "/targets", ids.target, "&runtime=docker"},
		{org + "/agents", ids.agent, "&targetRef=" + ids.target.String()},
		{env + "/assignments", ids.assignment, "&groupRef=" + ids.group.String() + "&targetRef=" + ids.target.String()},
		{org + "/enrollments", ids.enrollment, ""},
		{org + "/placement-groups", ids.group, "&runtime=docker"},
	}
	for _, item := range paths {
		t.Run(item.path[strings.LastIndexByte(item.path, '/')+1:], func(t *testing.T) {
			if item.id == (work.ID{}) {
				t.Fatal("inventory fixture is missing")
			}
			var page struct{ Items []json.RawMessage }
			f.call(t, false, "GET", item.path+"?pageSize=50"+item.filter, f.human, nil, 200, &page)
			if len(page.Items) == 0 {
				t.Fatal("inventory page is empty")
			}
			f.call(t, false, "GET", item.path+"?pageSize=0", f.human, nil, 400, nil)
			f.call(t, false, "GET", strings.Replace(item.path, f.org.String(), f.otherOrg.String(), 1), f.human, nil, 404, nil)
			f.call(t, false, "GET", item.path+"/"+newFixtureID(t).String(), f.human, nil, 404, nil)
			f.call(t, false, "GET", item.path+"/malformed", f.human, nil, 400, nil)
			f.call(t, false, "GET", item.path+"/"+item.id.String(), "", nil, 401, nil)
			result := f.send(f.ctx, false, "GET", item.path+"/"+item.id.String(), f.human, nil, nil)
			require(t, result.err)
			if result.status != 200 || !strings.HasPrefix(result.headers.Get("ETag"), `"sha256:`) {
				t.Fatalf("get returned %d or missing strong tag", result.status)
			}
		})
	}
	var page, next server.ServerPage
	paged := org + "/servers?pageSize=1"
	f.call(t, false, "GET", paged, f.human, nil, 200, &page)
	if len(page.Items) != 1 || page.NextPageToken == nil {
		t.Fatal("server cursor missing")
	}
	cursor := "&pageToken=" + url.QueryEscape(*page.NextPageToken)
	f.call(t, false, "GET", paged+cursor, f.human, nil, 200, &next)
	if len(next.Items) != 1 || next.Items[0].Metadata.Uid == page.Items[0].Metadata.Uid {
		t.Fatal("cursor repeated the first server")
	}
	f.call(t, false, "GET", paged+cursor+"&role=workload", f.human, nil, 400, nil)
	f.call(t, false, "GET", org+"/servers", f.pat, nil, 404, nil)
	f.call(t, false, "GET", org+"/enrollments", f.pat, nil, 401, nil)
}

func (f fleetFixture) checkExplanation(t *testing.T, ids fleetIDs, env string) {
	t.Helper()
	input := server.PlacementExplain{ApplicationRef: server.UID(ids.application), GroupRef: server.UID(ids.group), Service: "web", Replicas: 1}
	var explanation server.PlacementExplanation
	path := env + "/placement/explain"
	f.call(t, false, "POST", path, f.human, input, 200, &explanation)
	if explanation.Desired != 1 || len(explanation.Candidates) != 1 || work.ID(explanation.Candidates[0].TargetRef) != ids.target ||
		explanation.Candidates[0].Eligible || len(explanation.Candidates[0].Reasons) == 0 {
		t.Fatalf("unexpected placement simulation: %+v", explanation)
	}
	_, err := f.admin.Exec(f.ctx, `INSERT INTO codename.agent_certificates
		(org_id,agent_id,serial,trust_generation,enrollment_generation,certificate_chain_der,issued_at,expires_at)
		VALUES($1,$2,'certificate-serial'::bytea,1,1,'certificate-chain'::bytea,now(),now()+interval '1 hour')`,
		f.org.String(), ids.agent.String())
	require(t, err)
	f.call(t, false, "POST", path, f.human, input, 200, &explanation)
	if explanation.Available != 1 || !explanation.Candidates[0].Eligible {
		t.Fatal("eligible connected target was excluded")
	}
	input.Resources = &server.ResourceQuantity{Cpu: new("1")}
	f.call(t, false, "POST", path, f.human, input, 200, &explanation)
	candidate := explanation.Candidates[0]
	if explanation.Available != 1 || !candidate.Eligible || !slices.Contains(candidate.Reasons, "capacity-unverified") ||
		candidate.Reservation == nil || candidate.Reservation.Cpu == nil || *candidate.Reservation.Cpu != "1" {
		t.Fatal("unknown capacity affected eligibility or hid the requested reservation")
	}
	if explanation.Decision != "decided" || explanation.Runtime != "docker" || explanation.BasisGeneration != 1 ||
		explanation.Slots == nil || len(*explanation.Slots) != 1 || (*explanation.Slots)[0].Action != "keep" ||
		(*explanation.Slots)[0].TargetRef != server.UID(ids.target) || (*explanation.Slots)[0].Order != 0 {
		t.Fatalf("unexpected slot decision: %+v", explanation)
	}
	t.Run("E2E-25-j395-DockerServerRef", func(t *testing.T) { f.checkExplanationServerRef(t, ids.server, path, input) })
	f.checkExplanationCLI(t, ids, input, explanation)
	f.call(t, false, "POST", path, f.pat, input, 404, nil)
	input.Service = "unknown"
	f.call(t, false, "POST", path, f.human, input, 404, nil)
	input.Replicas = 101
	f.call(t, false, "POST", path, f.human, input, 422, nil)
}

func (f fleetFixture) checkKubernetesExplanation(t *testing.T, ids fleetIDs, cluster work.ID, env string) {
	t.Helper()
	group := newFixtureID(t)
	org := f.org.String()
	_, err := f.admin.Exec(f.ctx, `INSERT INTO codename.placement_groups(org_id,id,name,runtime)
		VALUES($1,$2,'fleet-kubernetes','kubernetes')`, org, group.String())
	require(t, err)
	_, err = f.admin.Exec(f.ctx, `INSERT INTO codename.placement_group_grants(org_id,project_id,environment_id,group_id)
		VALUES($1,$2,$3,$4)`, org, ids.project.String(), ids.environment.String(), group.String())
	require(t, err)
	_, err = f.admin.Exec(f.ctx, `INSERT INTO codename.placement_group_targets(org_id,group_id,target_id,runtime)
		SELECT org_id,$2,id,runtime FROM codename.targets WHERE org_id=$1 AND cluster_id=$3`, org, group.String(), cluster.String())
	require(t, err)
	input := server.PlacementExplain{ApplicationRef: server.UID(ids.application), GroupRef: server.UID(group),
		Service: "web", Replicas: 2, Scheduling: &server.Scheduling{Require: &map[string]string{"zone": "east"}}}
	var result server.PlacementExplanation
	path := env + "/placement/explain"
	f.call(t, false, "POST", path, f.human, input, 200, &result)
	if result.Runtime != "kubernetes" || result.Decision != "delegated" || result.Slots != nil || result.Delegation == nil ||
		result.Delegation.EligibleNodeCount != 0 || result.Delegation.Constraints["zone"] != "east" {
		t.Fatalf("unexpected delegated placement result: %+v", result)
	}
	assertInventoryUnverified(t, result)
	t.Run("E2E-25-j395-KubernetesServerRef", func(t *testing.T) { f.checkExplanationServerRef(t, ids.server, path, input) })
	revokeInventoryAgent := f.checkFleetNodeInventory(t, cluster, path, input)
	f.checkKubernetesPlanConstraints(t, cluster, group, env, input)
	t.Run("InventoryRevocation", revokeInventoryAgent)
	input.Scheduling.ServerRef = new(server.UID(ids.server))
	result = server.PlacementExplanation{}
	f.call(t, false, "POST", path, f.human, input, 200, &result)
	if result.Decision != "unsupported" || result.Delegation != nil || result.UnsupportedReason == nil ||
		*result.UnsupportedReason != "unsupported-cluster-constraints" {
		t.Fatalf("unexpected unsupported placement result: %+v", result)
	}
}

func (f fleetFixture) checkExplanationServerRef(t *testing.T, own work.ID, path string, input server.PlacementExplain) {
	t.Helper()
	foreign := newFixtureID(t)
	_, err := f.admin.Exec(f.ctx, `INSERT INTO codename.servers(org_id,id,name,roles,network_provider,labels)
		VALUES($1,$2,$3,'{workload}','byo','{}')`, f.otherOrg.String(), foreign.String(), "foreign-"+foreign.String())
	require(t, err)
	var scheduling server.Scheduling
	if input.Scheduling != nil {
		scheduling = *input.Scheduling
	}
	input.Scheduling = &scheduling
	scheduling.ServerRef = new(server.UID(own))
	f.call(t, false, "POST", path, f.human, input, 200, nil)
	missingBody := func(id work.ID) []byte {
		t.Helper()
		scheduling.ServerRef = new(server.UID(id))
		result := f.send(f.ctx, false, "POST", path, f.human, input, nil)
		require(t, result.err)
		var problem errcode.Problem
		require(t, json.Unmarshal(result.body, &problem))
		if result.status != 404 || problem.Code != errcode.RES001 || problem.RequestID == "" {
			t.Fatalf("serverRef returned HTTP %d, body %s", result.status, result.body)
		}
		return bytes.ReplaceAll(result.body, []byte(problem.RequestID), []byte("request-id"))
	}
	missing := missingBody(newFixtureID(t))
	if !bytes.Equal(missingBody(foreign), missing) || !bytes.Equal(missingBody(work.ID{}), missing) {
		t.Fatal("invisible and missing server references return different bodies")
	}
}

func (f fleetFixture) checkPlans(t *testing.T, ids fleetIDs, org string) (work.ID, work.ID) {
	t.Helper()
	serverSpec := server.ServerSpec{Network: server.PrivateNetwork{Provider: "byo", PrivateAddress: new("10.9.8.7")}, Roles: []server.AgentRole{"workload"}}
	add := server.ServerPlan{Name: "fleet-added", Spec: serverSpec}
	added := f.planAndApply(t, org+"/servers/plan", add)
	edit := server.ServerPlan{Name: add.Name, BaseGeneration: 1, Spec: serverSpec, Labels: &map[string]string{"zone": "west"}}
	f.planAndApply(t, org+"/servers/"+added.String()+"/edit/plan", edit)
	f.callHeaders(t, false, "POST", org+"/servers/"+newFixtureID(t).String()+"/edit/plan", f.human, edit,
		map[string]string{"Idempotency-Key": rand.Text()}, 404, nil)
	cluster := f.planAndApply(t, org+"/clusters/connect/plan", server.ClusterPlan{Name: "fleet-cluster", Namespace: "fleet",
		GatewayName: "public-gw", GatewayNamespace: "gateway", GatewayListener: "websecure", ProjectRef: server.UID(ids.project), EnvironmentRef: server.UID(ids.environment),
		Spec: server.ClusterSpec{Runtime: "kubernetes", Distribution: "k3s"}})
	group := server.PlacementGroupPlan{Name: "fleet-added-group", Spec: server.PlacementGroupSpec{Runtime: "docker",
		TargetRefs: []server.TargetRef{{Kind: "Server", Uid: server.UID(added)}}}}
	g := f.planAndApply(t, org+"/placement-groups/plan", group)
	group.BaseGeneration = 1
	group.Spec.TargetRefs = []server.TargetRef{{Kind: "Server", Uid: server.UID(ids.server)}}
	f.planAndApply(t, org+"/placement-groups/plan", group)
	var saved server.PlacementGroup
	f.call(t, false, "GET", org+"/placement-groups/"+g.String(), f.human, nil, 200, &saved)
	if len(saved.Spec.TargetRefs) != 1 || work.ID(saved.Spec.TargetRefs[0].Uid) != ids.server {
		t.Fatal("group membership was not replaced")
	}
	return cluster, added
}

func (f fleetFixture) planAndApply(t *testing.T, endpoint string, body any) work.ID {
	t.Helper()
	headers := map[string]string{"Idempotency-Key": rand.Text()}
	f.callHeaders(t, false, "POST", endpoint, f.pat, body, headers, 404, nil)
	f.callHeaders(t, false, "POST", endpoint, f.human, map[string]string{"unknown": "field"}, headers, 422, nil)
	var plan server.ChangePlan
	f.callHeaders(t, false, "POST", endpoint, f.human, body, headers, 201, &plan)
	if plan.Status == nil || len(plan.Status.Diff) == 0 {
		t.Fatal("plan omitted reviewed changes")
	}
	path := "/api/v1/change-plans/" + plan.Metadata.Uid.String() + "/apply"
	apply := applyTag(plan)
	stale := map[string]string{"Idempotency-Key": apply["Idempotency-Key"], "If-Match": plans.ETag(work.Digest{1})}
	f.callHeaders(t, false, "POST", path, f.human, map[string]any{}, stale, 412, nil)
	var op, replay server.Operation
	f.callHeaders(t, false, "POST", path, f.human, map[string]any{}, apply, 202, &op)
	f.callHeaders(t, false, "POST", path, f.human, map[string]any{}, apply, 202, &replay)
	if op.Status == nil || op.Status.Phase != "Succeeded" || op.Metadata.Uid != replay.Metadata.Uid {
		t.Fatal("inline plan did not complete or replay consistently")
	}
	var repeated server.ChangePlan
	f.callHeaders(t, false, "POST", endpoint, f.human, body, headers, 201, &repeated)
	if repeated.Metadata.Uid != plan.Metadata.Uid {
		t.Fatal("plan replay created another plan")
	}
	f.call(t, false, "GET", "/api/v1/operations/"+op.Metadata.Uid.String(), f.human, nil, 200, nil)
	return work.ID(plan.Spec.SubjectRef.Uid)
}

func (f fleetFixture) checkEnrollmentApproval(t *testing.T, ids fleetIDs, org string) {
	t.Helper()
	digest := work.Digest(sha256.Sum256([]byte("fleet-csr")))
	body := server.EnrollmentApprovalInput{BaseGeneration: 1, Fingerprint: "sha256:" + digest.String()}
	path := org + "/enrollments/" + ids.enrollment.String() + "/approve"
	headers := map[string]string{"Idempotency-Key": rand.Text(), "Codename-Step-Up": strings.Repeat("A", 43)}
	f.callHeaders(t, false, "POST", path, f.human, body, headers, 403, nil)
	f.callHeaders(t, false, "POST", path, f.pat, body, headers, 401, nil)
	f.callHeaders(t, false, "POST", org+"/enrollments/"+newFixtureID(t).String()+"/approve", f.human, body, headers, 404, nil)
	f.callHeaders(t, false, "POST", path, f.human, server.EnrollmentApprovalInput{BaseGeneration: 1, Fingerprint: "invalid"}, headers, 422, nil)
	intent := ports.ActionIntent{Action: "approveEnrollment",
		Digest:   trust.EnrollmentApprovalDigest(ids.enrollment, f.scope.Ref().OrganizationID, digest, work.ID{}),
		Resource: ports.ScopedResource{Scope: f.scope.Ref(), Resource: work.ResourceRef{ID: ids.enrollment}}}
	headers["Codename-Step-Up"] = f.fleetProof(t, intent, f.step+15)
	var first, replay server.EnrollmentStatus
	f.callHeaders(t, false, "POST", path, f.human, body, headers, 200, &first)
	f.callHeaders(t, false, "POST", path, f.human, body, headers, 200, &replay)
	if first != replay || first.Phase != "Approved" || first.Generation != 2 {
		t.Fatal("enrollment decision did not advance and replay")
	}
	body.BaseGeneration = 2
	f.callHeaders(t, false, "POST", path, f.human, body, headers, 409, nil)
	var count int
	require(t, f.admin.QueryRow(f.ctx, `SELECT count(*) FROM codename.enrollment_decisions WHERE org_id=$1 AND enrollment_id=$2`,
		f.org.String(), ids.enrollment.String()).Scan(&count))
	if count != 1 {
		t.Fatal("enrollment approval wrote duplicate proof evidence")
	}
}

func (f fleetFixture) fleetProof(t *testing.T, intent ports.ActionIntent, step int64) string {
	t.Helper()
	f.clock.now = time.Unix(step*30, 0)
	proof := f.proveIntent(t, f.ctx, f.auth, f.session, intent, step)
	defer proof.Destroy()
	var wire string
	require(t, proof.Reveal(func(raw []byte) error {
		wire = strings.TrimPrefix(string(raw), "cdn_step_")
		return nil
	}))
	return wire
}

func (f fleetFixture) checkRemoval(t *testing.T, org string, id work.ID) {
	t.Helper()
	if id == (work.ID{}) {
		t.Fatal("server to remove was not created")
	}
	path := org + "/servers/" + id.String() + "/remove/plan"
	body := map[string]int{"baseGeneration": 2}
	key := map[string]string{"Idempotency-Key": rand.Text()}
	f.callHeaders(t, false, "POST", path, f.pat, body, key, 404, nil)
	f.callHeaders(t, false, "POST", org+"/servers/"+newFixtureID(t).String()+"/remove/plan", f.human, body, key, 404, nil)
	f.callHeaders(t, false, "POST", path, f.human, map[string]int{"baseGeneration": -1}, key, 422, nil)
	f.callHeaders(t, false, "POST", path, f.human, map[string]int{"baseGeneration": 0}, key, 409, nil)
	var plan server.ChangePlan
	f.callHeaders(t, false, "POST", path, f.human, body, key, 201, &plan)
	digest, err := plans.ParseIfMatch(applyTag(plan)["If-Match"])
	require(t, err)
	intent, err := plans.ApplyIntent(model.ChangePlan{Action: model.PlanServerRemove, ID: model.PlanID(plan.Metadata.Uid), Digest: digest}, plans.Metadata{
		Resource: ports.ScopedResource{Scope: f.scope.Ref(), Resource: work.ResourceRef{ID: id, Generation: 2}},
	}, work.ID{})
	require(t, err)
	apply := applyTag(plan)
	applyPath := "/api/v1/change-plans/" + plan.Metadata.Uid.String() + "/apply"
	f.callHeaders(t, false, "POST", applyPath, f.human, map[string]any{}, apply, 403, nil)
	apply["Codename-Step-Up"] = f.fleetProof(t, intent, f.step+16)
	f.callHeaders(t, false, "POST", applyPath, f.human, map[string]any{}, apply, 202, nil)
	var removed server.Server
	f.call(t, false, "GET", org+"/servers/"+id.String(), f.human, nil, 200, &removed)
	if removed.Status == nil || removed.Status.Phase != server.CommonPhaseDecommissioned {
		t.Fatal("server was not decommissioned")
	}
}

func (f fleetFixture) checkFleetPlanApproval(t *testing.T, org string) {
	t.Helper()
	step := f.step + 17
	f.clock.now = time.Unix(step*30, 0)
	token := f.issueScopedToken(t, f.ctx, f.backend, f.auth, f.scope, f.session, identity.TokenSpec{
		Kind: identity.TokenAI, Scope: f.scope.Ref(), Permissions: []string{"servers:write"}, Toolsets: []string{"servers"},
		Risk: model.RiskSensitive, IPs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
	}, step)
	defer token.Value.Destroy()
	var bearer string
	require(t, token.Value.Reveal(func(raw []byte) error { bearer = string(raw); return nil }))
	path := org + "/servers/plan"
	body := server.ServerPlan{Name: "fleet-ai-server", Spec: server.ServerSpec{
		Network: server.PrivateNetwork{Provider: "byo"}, Roles: []server.AgentRole{"workload"},
	}}
	var plan server.ChangePlan
	f.callHeaders(t, false, "POST", path, bearer, body, map[string]string{"Idempotency-Key": rand.Text()}, 201, &plan)
	if plan.Status == nil || plan.Status.Phase != server.ChangePlanStatusPhaseAwaitingApproval {
		t.Fatal("fleet AI plan did not require approval")
	}
	applyPath := "/api/v1/change-plans/" + plan.Metadata.Uid.String() + "/apply"
	headers := applyTag(plan)
	f.callHeaders(t, false, "POST", applyPath, bearer, map[string]any{}, headers, 403, nil)

	var approvals server.ApprovalPage
	f.call(t, false, "GET", org+"/approvals", f.human, nil, 200, &approvals)
	var approval work.ID
	for _, value := range approvals.Items {
		if value.Spec.PlanRef == plan.Metadata.Uid {
			approval = work.ID(value.Metadata.Uid)
			break
		}
	}
	if approval == (work.ID{}) {
		t.Fatal("fleet plan approval is absent")
	}
	digest, err := plans.ParseIfMatch(headers["If-Match"])
	require(t, err)
	intent, err := plans.ApprovalIntent(f.scope.Ref(), []plans.ApprovalItem{
		{ID: approval, PlanID: model.PlanID(plan.Metadata.Uid), Digest: digest},
	}, false)
	require(t, err)
	f.callHeaders(t, false, "POST", org+"/approvals/"+approval.String()+"/approve", f.human, map[string]any{},
		map[string]string{"If-Match": headers["If-Match"], "Idempotency-Key": rand.Text(),
			"Codename-Step-Up": f.fleetProof(t, intent, step+1)}, 200, nil)
	f.callHeaders(t, false, "POST", applyPath, bearer, map[string]string{"approvalRef": approval.String()}, headers, 202, nil)
}

func (f fleetFixture) checkFleetCLI(t *testing.T, id work.ID) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	f.runFleetCLI(t, &stdout, &stderr, nil, []string{"server", "show", id.String(), "--org-id", f.org.String(), "-o", "json"})
	var result server.Server
	require(t, json.Unmarshal(stdout.Bytes(), &result))
	if result.Metadata.Name != "fleet-seed" {
		t.Fatal("CLI returned another server")
	}
}

func (f fleetFixture) checkExplanationCLI(t *testing.T, ids fleetIDs, input server.PlacementExplain, want server.PlacementExplanation) {
	t.Helper()
	raw, err := json.Marshal(input)
	require(t, err)
	var stdout, stderr bytes.Buffer
	f.runFleetCLI(t, &stdout, &stderr, bytes.NewReader(raw), []string{
		"placement", "explain", "--org-id", f.org.String(), "--project-id", ids.project.String(), "--environment-id", ids.environment.String(),
		"--from-stdin", "-o", "json",
	})
	var got server.PlacementExplanation
	require(t, json.Unmarshal(stdout.Bytes(), &got))
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("CLI placement response = %+v, REST response = %+v", got, want)
	}
}

func (f fleetFixture) runFleetCLI(t *testing.T, stdout, stderr *bytes.Buffer, input *bytes.Reader, args []string) {
	t.Helper()
	options := cli.Options{Stdout: stdout, Stderr: stderr,
		Getenv: func(name string) string {
			return map[string]string{"CODENAME_SERVER": "https://management.example.test", "CODENAME_TOKEN": f.human}[name]
		},
		NewClient: func(_ context.Context, c cli.Connection) (client.ClientInterface, error) {
			return client.NewClient(f.origin, client.WithHTTPClient(f.management), client.WithRequestEditorFn(func(_ context.Context, r *http.Request) error {
				return c.Credential.Reveal(func(raw []byte) error {
					r.Header.Set("Authorization", "Bearer "+string(raw))
					return nil
				})
			}))
		},
	}
	if input != nil {
		options.Stdin = input
	}
	if code := cli.Run(f.ctx, args, options); code != 0 {
		t.Fatalf("fleet CLI exited %d: %s", code, stderr.String())
	}
}

func (f fleetFixture) quarantineAgent(t *testing.T, agent work.ID) work.ID {
	t.Helper()
	incident := newFixtureID(t)
	_, err := f.admin.Exec(f.ctx, `
INSERT INTO codename.agent_identity_quarantines (installation_id,org_id,agent_id,enrollment_generation,
    trust_generation,incident_id,previous_certificate_fingerprint,previous_remote_address,incoming_certificate_fingerprint,incoming_remote_address)
SELECT o.installation_id,a.org_id,a.id,a.enrollment_generation,a.trust_generation,$3,
    sha256('before'::bytea),'192.0.2.1',sha256('after'::bytea),'2001:db8::1'
FROM codename.agents a JOIN codename.organizations o ON o.id=a.org_id WHERE a.org_id=$1 AND a.id=$2`,
		f.org.String(), agent.String(), incident.String())
	require(t, err)
	return incident
}

func (f fleetFixture) checkQuarantineApproval(t *testing.T, ids fleetIDs, org string) {
	t.Helper()
	_, err := f.admin.Exec(f.ctx, `
INSERT INTO codename.agent_certificates
    (org_id,agent_id,serial,trust_generation,enrollment_generation,certificate_chain_der,issued_at,expires_at)
SELECT $1,$2,'quarantine-serial'::bytea,1,1,'certificate-chain'::bytea,now(),now()+interval '1 hour'
WHERE NOT EXISTS (SELECT FROM codename.agent_certificates WHERE org_id=$1 AND agent_id=$2)`,
		f.org.String(), ids.agent.String())
	require(t, err)
	incident := f.quarantineAgent(t, ids.agent)
	var gatewayRead bool
	require(t, f.admin.QueryRow(f.ctx, "SELECT has_table_privilege('codename_gateway','codename.agent_identity_quarantines','SELECT')").Scan(&gatewayRead))
	if gatewayRead {
		t.Fatal("gateway role can read quarantine state directly")
	}
	path := org + "/agents/" + ids.agent.String()
	var node server.Agent
	f.call(t, false, "GET", path, f.human, nil, 200, &node)
	if node.Status == nil || node.Status.IdentityQuarantine == nil || work.ID(node.Status.IdentityQuarantine.IncidentId) != incident ||
		node.Status.IdentityQuarantine.IncomingConnection.RemoteAddress != "2001:db8::1" {
		t.Fatalf("incident missing from agent status: %+v", node.Status)
	}
	body := server.AgentQuarantineReleaseInput{IncidentId: server.UID(incident)}
	headers := map[string]string{"Idempotency-Key": rand.Text(), "Codename-Step-Up": strings.Repeat("A", 43)}
	f.callHeaders(t, false, "POST", path+"/quarantine/release", f.human, body, headers, 403, nil)
	encoded, err := plans.CanonicalInput(body)
	require(t, err)
	intent := ports.ActionIntent{Action: "releaseAgentQuarantine", Digest: sha256.Sum256(encoded),
		Resource: ports.ScopedResource{Scope: f.scope.Ref(), Resource: work.ResourceRef{ID: ids.agent}}}
	headers["Codename-Step-Up"] = f.fleetProof(t, intent, f.step+34)
	stale := server.AgentQuarantineReleaseInput{IncidentId: server.UID(newFixtureID(t))}
	f.callHeaders(t, false, "POST", path+"/quarantine/release", f.human, stale, headers, 409, nil)
	var operation, replay server.Operation
	f.callHeaders(t, false, "POST", path+"/quarantine/release", f.human, body, headers, 200, &operation)
	f.callHeaders(t, false, "POST", path+"/quarantine/release", f.human, body, headers, 200, &replay)
	if operation.Metadata.Uid == (server.UID{}) || operation.Metadata.Uid != replay.Metadata.Uid ||
		operation.Spec.Type != "releaseAgentQuarantine" || operation.Status == nil || operation.Status.Phase != "Succeeded" {
		t.Fatalf("quarantine release and replay must return the same completed operation: %+v / %+v", operation, replay)
	}
	var stdout, stderr bytes.Buffer
	f.runFleetCLI(t, &stdout, &stderr, bytes.NewReader([]byte(headers["Codename-Step-Up"])), []string{
		"agent", "release-quarantine", ids.agent.String(), "--org-id", f.org.String(), "--incident-id", incident.String(),
		"--idempotency-key", headers["Idempotency-Key"], "--step-up-stdin", "-o", "json",
	})
	var fromCLI server.Operation
	require(t, json.Unmarshal(stdout.Bytes(), &fromCLI))
	if fromCLI.Metadata.Uid != operation.Metadata.Uid {
		t.Fatal("CLI replay returned a different operation")
	}
	f.assertQuarantineRelease(t, incident, "releaseAgentQuarantine")
	var denied int
	require(t, f.admin.QueryRow(f.ctx, `
SELECT count(*) FROM codename.audit_events WHERE org_id=$1 AND action='releaseAgentQuarantine'
    AND result='denied' AND safe_fields #>> '{pathIds,agentId}'=$2`, f.org.String(), ids.agent.String()).Scan(&denied))
	if denied != 2 {
		t.Fatalf("expected two organization audit denials, got %d", denied)
	}
}

func (f fleetFixture) checkQuarantinedEnrollment(t *testing.T, ids fleetIDs, org string) {
	t.Helper()
	incident := f.quarantineAgent(t, ids.agent)
	enrollment := newFixtureID(t)
	const csr = "fixture-return-csr"
	digest := sha256.Sum256([]byte(csr))
	_, err := f.admin.Exec(f.ctx, `
INSERT INTO codename.enrollments (org_id,id,target_id,agent_id,requested_roles,token_mac,consumed_at,
    csr_fingerprint,csr_der,delivery_public_key,trust_generation,expires_at,phase)
SELECT org_id,$3,target_id,$4,requested_roles,sha256($3::uuid::text::bytea),now(),
    sha256($5::text::bytea),$5::text::bytea,delivery_public_key,trust_generation,now()+interval '1 hour','Pending'
FROM codename.enrollments WHERE org_id=$1 AND id=$2`,
		f.org.String(), ids.enrollment.String(), enrollment.String(), ids.agent.String(), csr)
	require(t, err)
	// The return approval names the expired certificate that the signer compares with the returning peer.
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(29), NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: time.Now().Add(-time.Hour)}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	require(t, err)
	_, err = f.admin.Exec(f.ctx, `
UPDATE codename.agent_certificates SET issued_at=now()-interval '2 hours',expires_at=now()-interval '1 hour',certificate_chain_der=$3
WHERE org_id=$1 AND agent_id=$2`, f.org.String(), ids.agent.String(), certificate)
	require(t, err)
	f.checkExpiredQuarantineReleaseDenied(t, ids.agent, incident, org)
	path := org + "/enrollments/" + enrollment.String()
	var status server.EnrollmentStatus
	f.call(t, false, "GET", path, f.human, nil, 200, &status)
	if status.IdentityQuarantine == nil || work.ID(status.IdentityQuarantine.IncidentId) != incident {
		t.Fatalf("incident missing from return status: %+v", status)
	}
	body := server.EnrollmentApprovalInput{BaseGeneration: 1, Fingerprint: "sha256:" + work.Digest(digest).String()}
	headers := map[string]string{"Idempotency-Key": rand.Text(), "Codename-Step-Up": strings.Repeat("A", 43)}
	f.callHeaders(t, false, "POST", path+"/approve", f.human, body, headers, 409, nil)
	body.QuarantineIncidentId = new(server.UID(incident))
	f.callHeaders(t, false, "POST", path+"/approve", f.human, body, headers, 403, nil)
	intent := ports.ActionIntent{Action: "approveEnrollment",
		Digest:   trust.EnrollmentApprovalDigest(enrollment, f.scope.Ref().OrganizationID, work.Digest(digest), incident),
		Resource: ports.ScopedResource{Scope: f.scope.Ref(), Resource: work.ResourceRef{ID: enrollment}}}
	headers["Codename-Step-Up"] = f.fleetProof(t, intent, f.step+36)
	status = server.EnrollmentStatus{}
	f.callHeaders(t, false, "POST", path+"/approve", f.human, body, headers, 200, &status)
	if status.Phase != "Approved" || status.IdentityQuarantine != nil {
		t.Fatalf("approval did not release quarantine: %+v", status)
	}
	f.assertQuarantineRelease(t, incident, "approveEnrollment")
	f.assertReturnApproval(t, ids.agent, enrollment, incident, sha256.Sum256(certificate), intent.Digest)
	f.assertSignerReturnApproval(t, ids.agent, enrollment, incident)
}

// assertSignerReturnApproval reads the approval as the signer does before it issues the return. The
// incident it names was released by its own proof, so the quarantine no longer blocks it, and its
// consumed intent equals the approveEnrollment intent recomputed from the row.
func (f fleetFixture) assertSignerReturnApproval(t *testing.T, agent, enrollment, incident work.ID) {
	t.Helper()
	var slot stringID
	require(t, f.admin.QueryRow(f.ctx, `SELECT id::text FROM codename.agent_replacement_approvals WHERE org_id=$1 AND enrollment_id=$2`,
		f.org.String(), enrollment.String()).Scan(&slot))
	store, err := postgres.Open(f.ctx, f.signerDSN, postgres.Signer, 1)
	require(t, err)
	defer store.Close()
	scope := postgres.AgentScope{Installation: f.scope.Ref().InstallationID, Org: f.org, Agent: agent}
	require(t, store.InAgentTx(f.ctx, scope, false, func(tx *postgres.AgentTx) error {
		row, err := tx.ReplacementApproval(f.ctx, work.ID(slot), "return")
		if err != nil {
			return err
		}
		if row.Request != enrollment || row.Incident != incident ||
			row.Intent != trust.EnrollmentApprovalDigest(row.Request, f.org, row.CSR, row.Incident) {
			t.Fatalf("signer read return approval %+v", row)
		}
		return nil
	}))
}

// assertReturnApproval checks the approval that the signer consumes for the approved return: it names
// the request, the incident its proof released, the expired certificate, the request's CSR and new
// key, and the approveEnrollment intent of the consumed proof.
func (f fleetFixture) assertReturnApproval(t *testing.T, agent, enrollment, incident work.ID, certificate, intent work.Digest) {
	t.Helper()
	var count int
	require(t, f.admin.QueryRow(f.ctx, `
SELECT count(*) FROM codename.agent_replacement_approvals ap
JOIN codename.enrollments e ON (e.org_id,e.id)=(ap.org_id,ap.enrollment_id)
JOIN codename.enrollment_decisions d ON (d.org_id,d.enrollment_id,d.mfa_challenge_id)=(e.org_id,e.id,ap.mfa_challenge_id)
JOIN codename.agents a ON (a.org_id,a.id)=(ap.org_id,ap.agent_id)
JOIN codename.mfa_consumptions m ON m.challenge_id=ap.mfa_challenge_id AND m.action_intent_digest=ap.intent_digest
WHERE ap.org_id=$1 AND ap.agent_id=$2 AND ap.enrollment_id=$3 AND ap.quarantine_incident_id=$4 AND ap.purpose='return'
  AND ap.previous_certificate=$5 AND ap.intent_digest=$6 AND ap.csr_digest=e.csr_fingerprint
  AND ap.new_key_id=sha256(e.delivery_public_key) AND ap.previous_key_id=sha256(a.delivery_public_key)
  AND ap.enrollment_generation=a.enrollment_generation AND ap.expires_at=e.expires_at AND ap.consumed_at IS NULL`,
		f.org.String(), agent.String(), enrollment.String(), incident.String(), certificate[:], intent[:]).Scan(&count))
	if count != 1 {
		t.Fatalf("return approval rows = %d, want 1", count)
	}
}

func (f fleetFixture) assertQuarantineRelease(t *testing.T, incident work.ID, action string) {
	t.Helper()
	var count int
	require(t, f.admin.QueryRow(f.ctx, `
SELECT count(*) FROM codename.agent_identity_quarantines q JOIN codename.mfa_consumptions m
    ON q.release_mfa_challenge_id=m.challenge_id
JOIN codename.operations o ON (o.org_id,o.id)=(q.org_id,q.release_operation_id)
JOIN codename.change_plans p ON (p.org_id,p.id)=(o.org_id,o.plan_id)
WHERE q.org_id=$1 AND q.incident_id=$2 AND q.released_at IS NOT NULL AND m.action=$3
    AND o.action=$3 AND o.phase='Succeeded' AND o.scope_kind='organization' AND p.phase='Applied' `,
		f.org.String(), incident.String(), action).Scan(&count))
	if count != 1 {
		t.Fatalf("expected one release bound to consumed MFA, got %d", count)
	}
}

func (f fleetFixture) checkExpiredQuarantineReleaseDenied(t *testing.T, agent, incident work.ID, org string) {
	t.Helper()
	body := server.AgentQuarantineReleaseInput{IncidentId: server.UID(incident)}
	encoded, err := plans.CanonicalInput(body)
	require(t, err)
	intent := ports.ActionIntent{Action: "releaseAgentQuarantine", Digest: sha256.Sum256(encoded),
		Resource: ports.ScopedResource{Scope: f.scope.Ref(), Resource: work.ResourceRef{ID: agent}}}
	proof := f.fleetProof(t, intent, f.step+35)
	headers := map[string]string{"Idempotency-Key": rand.Text(), "Codename-Step-Up": proof}
	query := `
SELECT (SELECT count(*) FROM codename.mfa_consumptions),
       (SELECT count(*) FROM codename.agent_identity_quarantines WHERE org_id=$1 AND incident_id=$2 AND released_at IS NOT NULL)`
	var before, after, released int
	require(t, f.admin.QueryRow(f.ctx, query, f.org.String(), incident.String()).Scan(&before, &released))
	var problem server.Problem
	f.callHeaders(t, false, "POST", org+"/agents/"+agent.String()+"/quarantine/release", f.human, body, headers, 409, &problem)
	if problem.Code != "E-PLAN-003" {
		t.Fatalf("expired certificate quarantine release: %s", problem.Code)
	}
	require(t, f.admin.QueryRow(f.ctx, query, f.org.String(), incident.String()).Scan(&after, &released))
	if after != before || released != 0 {
		t.Fatalf("expired certificate release consumed MFA (%d to %d) or released an incident (%d)", before, after, released)
	}
}

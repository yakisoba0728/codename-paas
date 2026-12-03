//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/client/cli"
	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/gen/openapi/client"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func (f *apiFixture) checkEdgeInventory(t *testing.T, admin *pgx.Conn, installation, otherOrg work.ID, human, limited string) {
	t.Helper()
	project, env := newFixtureID(t), newFixtureID(t)
	group, app, service, route := newFixtureID(t), newFixtureID(t), newFixtureID(t), newFixtureID(t)
	secret, version, account, tunnel := newFixtureID(t), newFixtureID(t), newFixtureID(t), newFixtureID(t)
	node, target := newFixtureID(t), newFixtureID(t)
	channel, secondChannel := newFixtureID(t), newFixtureID(t)
	tx, err := admin.Begin(f.ctx)
	require(t, err)
	defer func() { _ = tx.Rollback(f.ctx) }()
	seed := []struct {
		sql  string
		args []any
	}{
		{"INSERT INTO codename.projects(org_id,id,name) VALUES($1,$2,'edge-project')", []any{f.org, project}},
		{"INSERT INTO codename.environments(org_id,project_id,id,name,protected) VALUES($1,$2,$3,'edge-env',true)", []any{f.org, project, env}},
		{"INSERT INTO codename.placement_groups(org_id,id,name,runtime) VALUES($1,$2,'edge-group','docker')", []any{f.org, group}},
		{"INSERT INTO codename.servers(org_id,id,name,roles,network_provider) VALUES($1,$2,'edge-node','{workload}','byo')", []any{f.org, node}},
		{"INSERT INTO codename.targets(org_id,id,runtime,server_id) VALUES($1,$2,'docker',$3)", []any{f.org, target, node}},
		{"INSERT INTO codename.placement_group_targets(org_id,group_id,target_id,runtime) VALUES($1,$2,$3,'docker')", []any{f.org, group, target}},
		{"INSERT INTO codename.placement_group_grants(org_id,project_id,environment_id,group_id) VALUES($1,$2,$3,$4)", []any{f.org, project, env, group}},
		{"INSERT INTO codename.applications(org_id,project_id,environment_id,id,name,spec_digest,spec) VALUES($1,$2,$3,$4,'edge-app',sha256(convert_to('{}','UTF8')),'{}')", []any{f.org, project, env, app}},
		{"INSERT INTO codename.services(org_id,project_id,environment_id,application_id,id,name,availability,spec) VALUES($1,$2,$3,$4,$5,'web','replicated','{}')", []any{f.org, project, env, app, service}},
		{"INSERT INTO codename.routes(org_id,project_id,environment_id,application_id,service_id,id,host,port_name,exposure_mode,dns_mode,routing_mode,selected_group_id,name) VALUES($1,$2,$3,$4,$5,$6,'rest-edge.example.test','http','edge','manual','single',$7,'edge-route')", []any{f.org, project, env, app, service, route, group}},
		{"INSERT INTO codename.host_reservations(host,installation_id,org_id,route_id,reservation_kind,reservation_generation) VALUES('rest-edge.example.test',$1,$2,$3,'route',1)", []any{installation, f.org, route}},
		{"INSERT INTO codename.secret_refs(org_id,id,secret_key,delivery_mode) VALUES($1,$2,'EDGE_PROVIDER','file')", []any{f.org, secret}},
		{"INSERT INTO codename.secret_versions(org_id,secret_id,id,version_no,purpose) VALUES($1,$2,$3,1,'provider-cloudflare')", []any{f.org, secret, version}},
		{"INSERT INTO codename.provider_accounts(org_id,id,name,provider_type,provider_account_id,credential_version_id) VALUES($1,$2,'edge-account','cloudflare','recorded-account',$3)", []any{f.org, account, version}},
		{"INSERT INTO codename.tunnels(org_id,id,group_id,account_id,phase,name) VALUES($1,$2,$3,$4,'Pending','edge-tunnel')", []any{f.org, tunnel, group, account}},
		{"INSERT INTO codename.notification_channels(org_id,id,name,endpoint,event_types) VALUES($1,$2,'edge-channel','https://example.test/hidden',ARRAY['example.codename.operation.completed']),($1,$3,'other-channel','https://example.test/hidden',ARRAY['example.codename.operation.completed'])", []any{f.org, channel, secondChannel}},
	}
	for _, row := range seed {
		args := make([]any, len(row.args))
		for i, arg := range row.args {
			args[i] = arg.(work.ID).String()
		}
		_, err := tx.Exec(f.ctx, row.sql, args...)
		require(t, err)
	}
	require(t, tx.Commit(f.ctx))
	org := "/api/v1/organizations/" + f.org.String()
	envPath := org + "/projects/" + project.String() + "/environments/" + env.String()
	for _, row := range []struct {
		name, path, alternate string
		id                    work.ID
	}{
		{"route", envPath + "/routes", org + "/projects/" + project.String() + "/environments/" + newFixtureID(t).String() + "/routes", route},
		{"provider", org + "/provider-accounts", "/api/v1/organizations/" + otherOrg.String() + "/provider-accounts", account},
		{"tunnel", org + "/tunnels", "/api/v1/organizations/" + otherOrg.String() + "/tunnels", tunnel},
		{"notification", org + "/notifications", "/api/v1/organizations/" + otherOrg.String() + "/notifications", channel},
	} {
		t.Run(row.name, func(t *testing.T) {
			var page struct{ Items []json.RawMessage }
			f.call(t, false, "GET", row.path, human, nil, 200, &page)
			if len(page.Items) == 0 {
				t.Fatal("seeded resource was missing from list")
			}
			var resource json.RawMessage
			f.call(t, false, "GET", row.path+"/"+row.id.String(), human, nil, 200, &resource)
			if !bytes.Contains(resource, []byte(row.id.String())) || bytes.Contains(resource, []byte("/hidden")) {
				t.Fatalf("unexpected resource representation: %s", resource)
			}
			f.call(t, false, "GET", row.path+"/"+newFixtureID(t).String(), human, nil, 404, nil)
			f.call(t, false, "GET", row.alternate, human, nil, 404, nil)
			f.call(t, false, "GET", row.path, limited, nil, 404, nil)
			f.call(t, false, "GET", row.path+"/"+row.id.String(), limited, nil, 404, nil)
			f.call(t, false, "GET", row.path+"/invalid", human, nil, 400, nil)
			f.call(t, false, "GET", row.path+"?pageSize=101", human, nil, 400, nil)
		})
	}
	var first, second server.NotificationSummaryPage
	f.call(t, false, "GET", org+"/notifications?pageSize=1", human, nil, 200, &first)
	if len(first.Items) != 1 || first.NextPageToken == nil {
		t.Fatal("first notification page did not have a continuation")
	}
	f.call(t, false, "GET", org+"/notifications?pageSize=1&pageToken="+*first.NextPageToken, human, nil, 200, &second)
	if len(second.Items) != 1 || second.Items[0].Uid == first.Items[0].Uid {
		t.Fatal("incorrect notification continuation")
	}
	f.call(t, false, "GET", org+"/tunnels?pageToken="+*first.NextPageToken, human, nil, 400, nil)
	f.call(t, false, "GET", envPath+"/routes?service=other", human, nil, 200, &server.RoutePage{})
	f.checkEdgeCLI(t, human)
	t.Run("TestDelivery", func(t *testing.T) {
		f.checkNotificationTestDelivery(t, admin, installation, channel, org, human, limited)
	})
	t.Run("Plans", func(t *testing.T) { f.checkEdgeConfigurationPlans(t, version, org, human, limited) })
	t.Run("Specs", func(t *testing.T) {
		f.checkEnvironmentSpecs(t, admin, app, group, envPath, human, limited)
		f.checkSpecConfigurationPlans(t, envPath, human, limited)
		f.checkSpecInventoryApply(t, envPath, human, node, group)
	})
}

func (f *apiFixture) checkEdgeCLI(t *testing.T, token string) {
	t.Helper()
	var output, errors bytes.Buffer
	code := cli.Run(f.ctx, []string{"notification", "list", "--org", f.org.String(), "--server", "https://edge.example.test", "-o", "json"}, cli.Options{
		Stdout: &output, Stderr: &errors,
		NewClient: func(context.Context, cli.Connection) (client.ClientInterface, error) {
			return client.NewClient(f.origin, client.WithHTTPClient(f.management),
				client.WithRequestEditorFn(func(_ context.Context, req *http.Request) error {
					req.Header.Set("Authorization", "Bearer "+token)
					return nil
				}))
		},
	})
	if code != 0 || !strings.Contains(output.String(), "edge-channel") {
		t.Fatalf("notification list failed (%d): %s", code, errors.String())
	}
}

func (f *apiFixture) checkEnvironmentSpecs(t *testing.T, admin *pgx.Conn, app, group work.ID, path, human, limited string) {
	t.Helper()
	appSpec := fmt.Sprintf(`{"services":{"web":{"type":"web","availability":"replicated"}},"placements":[{"name":"web","service":"web","groupRef":"%s","replicas":1}]}`, group)
	_, err := admin.Exec(f.ctx, "UPDATE codename.applications SET spec=$3 WHERE org_id=$1 AND id=$2", f.org.String(), app.String(), appSpec)
	require(t, err)
	var bundle server.Bundle
	f.call(t, false, "GET", path+"/spec/export", human, nil, 200, &bundle)
	if len(bundle.Documents) != 3 || len(bundle.RequiredSecretKeys) != 0 {
		t.Fatal("expected the application, group and route in the exported declarations")
	}
	var validated server.SpecValidation
	f.call(t, false, "POST", path+"/spec/validate", human, server.SpecInput{Documents: bundle.Documents}, 200, &validated)
	if !validated.Valid || len(validated.Errors) > 0 {
		t.Fatalf("exported declarations had validation issues: %+v", validated.Errors)
	}
	var diff server.SpecDifference
	f.call(t, false, "POST", path+"/spec/diff", human, server.SpecInput{Documents: bundle.Documents}, 200, &diff)
	if len(diff.Diff) != 0 || diff.BaseGenerations["Application/edge-app"] != 1 {
		t.Fatalf("unexpected difference against the exported configuration: %+v", diff)
	}
	application, err := bundle.Documents[0].AsApplicationDeclaration()
	require(t, err)
	application.Spec.Placements[0].Replicas = 2
	var changed server.Declaration
	require(t, changed.FromApplicationDeclaration(application))
	f.call(t, false, "POST", path+"/spec/diff", human, server.SpecInput{Documents: []server.Declaration{changed}}, 200, &diff)
	if len(diff.Diff) != 1 || diff.Diff[0].Change != "replace" || diff.Diff[0].Path != "/Application/edge-app" {
		t.Fatalf("application change was missing from diff: %+v", diff)
	}
	input := server.SpecInput{Documents: []server.Declaration{changed, changed}}
	f.call(t, false, "POST", path+"/spec/validate", human, input, 200, &validated)
	if validated.Valid || len(validated.Errors) != 1 {
		t.Fatal("duplicate declarations were not rejected")
	}
	f.call(t, false, "POST", path+"/spec/diff", human, input, 422, nil)
	f.call(t, false, "GET", path+"/spec/export", limited, nil, 404, nil)
	for _, action := range []string{"validate", "diff"} {
		f.call(t, false, "POST", path+"/spec/"+action, limited, input, 404, nil)
		f.call(t, false, "POST", path+"/spec/"+action, human, map[string]any{"documents": []any{}}, 422, nil)
	}
	wrong := path[:strings.LastIndexByte(path, '/')+1] + newFixtureID(t).String()
	f.call(t, false, "GET", wrong+"/spec/export", human, nil, 404, nil)
	for _, action := range []string{"validate", "diff"} {
		f.call(t, false, "POST", wrong+"/spec/"+action, human, input, 404, nil)
	}
}

func (f *apiFixture) checkEdgeConfigurationPlans(t *testing.T, credential work.ID, org, human, limited string) {
	t.Helper()
	for _, change := range []struct {
		name, path, resource string
		phase                string
		input, invalid       map[string]any
	}{
		{"notification", "/notifications/plan", "/notifications", "Succeeded", map[string]any{
			"name": "new-notification", "endpoint": "https://webhook.example.test/events",
			"eventTypes": []string{"example.codename.operation.succeeded"}, "baseGeneration": 0,
		}, map[string]any{
			"name": "new-notification", "endpoint": "https://webhook.example.test/events",
			"eventTypes": []string{"example.codename.operation.succeeded", "example.codename.operation.succeeded"}, "baseGeneration": 0,
		}},
		{"provider", "/provider-accounts/connect/plan", "/provider-accounts", "Queued", map[string]any{
			"name": "new-provider", "baseGeneration": 0, "spec": map[string]any{
				"accountId": "recorded-account", "type": "cloudflare", "credentialRef": credential.String(), "zoneRefs": []string{"recorded-zone"},
			},
		}, map[string]any{
			"name": "new-provider", "baseGeneration": 0, "spec": map[string]any{
				"accountId": "recorded-account", "type": "cloudflare", "credentialRef": credential.String(), "allowedTags": []string{"tag:codename-cp"},
			},
		}},
	} {
		t.Run(change.name, func(t *testing.T) {
			headers := map[string]string{"Idempotency-Key": rand.Text()}
			f.callHeaders(t, false, "POST", org+change.path, limited, change.input, headers, 404, nil)
			f.callHeaders(t, false, "POST", org+change.path, human, change.invalid, headers, 422, nil)
			var plan, replay server.ChangePlan
			f.callHeaders(t, false, "POST", org+change.path, human, change.input, headers, 201, &plan)
			if plan.Spec.SubjectRef.Uid == (server.UID{}) || plan.Status.BaseGeneration != 0 ||
				len(plan.Status.Diff) != 1 || plan.Status.Diff[0].Change != "add" {
				t.Fatalf("invalid configuration plan: %+v", plan)
			}
			path := "/api/v1/change-plans/" + plan.Metadata.Uid.String()
			target := org + change.resource + "/" + plan.Spec.SubjectRef.Uid.String()
			f.call(t, false, "GET", target, human, nil, 404, nil)
			applyHeaders := map[string]string{"Idempotency-Key": rand.Text(), "If-Match": `"sha256:` + strings.Repeat("a", 64) + `"`}
			f.callHeaders(t, false, "POST", path+"/apply", human, map[string]any{}, applyHeaders, 412, nil)
			applyHeaders["If-Match"] = `"` + plan.Status.Digest + `"`
			var op, repeated server.Operation
			f.callHeaders(t, false, "POST", path+"/apply", human, map[string]any{}, applyHeaders, 202, &op)
			if string(op.Status.Phase) != change.phase || op.Spec.SubjectRef.Uid != plan.Spec.SubjectRef.Uid {
				t.Fatalf("unexpected configuration operation: %+v", op)
			}
			f.call(t, false, "GET", target, human, nil, 200, nil)
			f.callHeaders(t, false, "POST", path+"/apply", human, map[string]any{}, applyHeaders, 202, &repeated)
			if op.Metadata.Uid != repeated.Metadata.Uid {
				t.Fatal("apply replay created a different operation")
			}
			f.callHeaders(t, false, "POST", org+change.path, human, change.input, headers, 201, &replay)
			if replay.Metadata.Uid != plan.Metadata.Uid {
				t.Fatal("plan replay created a different plan")
			}
			headers["Idempotency-Key"] = rand.Text()
			f.callHeaders(t, false, "POST", org+change.path, human, change.input, headers, 409, nil)
		})
	}
}

func (f *apiFixture) checkSpecConfigurationPlans(t *testing.T, path, human, limited string) {
	t.Helper()
	for _, operation := range []struct{ path, secret string }{
		{"/spec/plan", "SPEC_CONFIG"}, {"/imports/bundle/plan", "BUNDLE_CONFIG"},
	} {
		spec := map[string]any{"apiVersion": "codename.example/v1alpha1", "kind": "SecretRef",
			"metadata": map[string]string{"name": "new-secret"}, "spec": map[string]string{"key": operation.secret}}
		documents := []any{spec}
		input := map[string]any{
			"baseGenerations": map[string]int{"SecretRef/" + operation.secret: 0},
		}
		if strings.HasPrefix(operation.path, "/imports/") {
			input["bundle"] = map[string]any{"documents": documents, "requiredSecretKeys": []string{operation.secret}}
		} else {
			input["documents"] = documents
		}
		headers := map[string]string{"Idempotency-Key": rand.Text()}
		f.callHeaders(t, false, "POST", path+operation.path, limited, input, headers, 404, nil)
		f.callHeaders(t, false, "POST", path+operation.path, human, map[string]any{}, headers, 422, nil)
		wrong := path[:strings.LastIndexByte(path, '/')+1] + newFixtureID(t).String()
		f.callHeaders(t, false, "POST", wrong+operation.path, human, input, headers, 404, nil)
		var plan server.ChangePlan
		f.callHeaders(t, false, "POST", path+operation.path, human, input, headers, 201, &plan)
		if len(plan.Status.Diff) == 0 || plan.Spec.SubjectRef.Kind != "Environment" {
			t.Fatalf("specification plan did not bind to environment: %+v", plan)
		}
		apply := "/api/v1/change-plans/" + plan.Metadata.Uid.String() + "/apply"
		var op server.Operation
		f.callHeaders(t, false, "POST", apply, human, map[string]any{}, map[string]string{
			"Idempotency-Key": rand.Text(), "If-Match": `"` + plan.Status.Digest + `"`,
		}, 202, &op)
		if op.Status.Phase != "Succeeded" {
			t.Fatalf("invalid specification operation: %+v", op)
		}
		var bundle server.Bundle
		f.call(t, false, "GET", path+"/spec/export", human, nil, 200, &bundle)
		if !slices.Contains(bundle.RequiredSecretKeys, operation.secret) {
			t.Fatalf("required key missing from export: %+v", bundle.RequiredSecretKeys)
		}
		f.callHeaders(t, false, "POST", path+operation.path, human, input, headers, 201, &plan)
	}
}

func (f *apiFixture) checkNotificationApproval(t *testing.T, ctx context.Context, backend *postgres.IdentityStore,
	auth *identity.Service, human model.TenantScope, session ports.HumanSession, token string, clock *testClock) {
	t.Helper()
	step := max(clock.now.Unix()/30, f.step+18) + 1
	clock.now = time.Unix(step*30, 0)
	issued := f.issueScopedToken(t, ctx, backend, auth, human, session, identity.TokenSpec{
		Kind: identity.TokenAI, Scope: human.Ref(), Permissions: []string{"notifications:write"},
		Toolsets: []string{"config"}, Risk: model.RiskSensitive, IPs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
	}, step)
	defer issued.Value.Destroy()
	var ai string
	require(t, issued.Value.Reveal(func(raw []byte) error { ai = string(raw); return nil }))
	org := "/api/v1/organizations/" + f.org.String()
	var plan server.ChangePlan
	f.callHeaders(t, false, "POST", org+"/notifications/plan", ai, map[string]any{
		"name": "approved-notification", "endpoint": "https://webhook.example.test/events",
		"eventTypes": []string{"example.codename.operation.succeeded"}, "baseGeneration": 0,
	}, map[string]string{"Idempotency-Key": rand.Text()}, 201, &plan)
	if plan.Status.Phase != server.ChangePlanStatusPhaseAwaitingApproval {
		t.Fatal("sensitive automation plan failed to request approval")
	}
	planID := model.PlanID(plan.Metadata.Uid)
	digest, err := plans.ParseIfMatch(`"` + plan.Status.Digest + `"`)
	require(t, err)
	applyPath := "/api/v1/change-plans/" + plan.Metadata.Uid.String() + "/apply"
	headers := map[string]string{"Idempotency-Key": rand.Text(), "If-Match": plans.ETag(digest)}
	f.callHeaders(t, false, "POST", applyPath, ai, map[string]any{}, headers, 403, nil)
	var page server.ApprovalPage
	f.call(t, false, "GET", org+"/approvals", token, nil, 200, &page)
	var approval work.ID
	for _, item := range page.Items {
		if model.PlanID(item.Spec.PlanRef) == planID {
			approval = work.ID(item.Metadata.Uid)
			break
		}
	}
	if approval == (work.ID{}) {
		t.Fatal("configuration approval was missing from the inbox")
	}
	intent, err := plans.ApprovalIntent(human.Ref(), []plans.ApprovalItem{{ID: approval, PlanID: planID, Digest: digest}}, false)
	require(t, err)
	clock.now = time.Unix((step+1)*30, 0)
	proof := f.proveIntent(t, ctx, auth, session, intent, step+1)
	defer proof.Destroy()
	approvalHeaders := map[string]string{"Idempotency-Key": rand.Text(), "If-Match": plans.ETag(digest)}
	require(t, proof.Reveal(func(raw []byte) error {
		approvalHeaders["Codename-Step-Up"] = strings.TrimPrefix(string(raw), "cdn_step_")
		return nil
	}))
	f.callHeaders(t, false, "POST", org+"/approvals/"+approval.String()+"/approve", token, map[string]any{}, approvalHeaders, 200, &server.Approval{})
	var op server.Operation
	f.callHeaders(t, false, "POST", applyPath, ai, map[string]any{"approvalRef": approval.String()}, headers, 202, &op)
	if op.Status.Phase != "Succeeded" {
		t.Fatal("approved configuration did not apply")
	}
}

type edgeRecordedEgress struct {
	requests []ports.BoundedRequest
}

func (m *edgeRecordedEgress) Do(_ context.Context, destination ports.ApprovedDestination, request ports.BoundedRequest) (ports.BoundedResponse, error) {
	if _, err := destination.ResolveURL(request.URL); err != nil {
		return ports.BoundedResponse{}, err
	}
	m.requests = append(m.requests, request)
	return ports.BoundedResponse{Status: http.StatusNoContent}, nil
}

func (f *apiFixture) checkNotificationTestDelivery(t *testing.T, admin *pgx.Conn, installation, channel work.ID, org, human, limited string) {
	t.Helper()
	target := org + "/notifications/" + channel.String()
	path := target + "/test/plan"
	headers := map[string]string{"Idempotency-Key": rand.Text()}
	payload := map[string]int{"baseGeneration": 1}
	f.callHeaders(t, false, "POST", path, limited, payload, headers, 404, nil)
	f.callHeaders(t, false, "POST", org+"/notifications/"+newFixtureID(t).String()+"/test/plan", human, payload, headers, 404, nil)
	f.callHeaders(t, false, "POST", path, human, map[string]int{"baseGeneration": 0}, headers, 422, nil)
	var plan server.ChangePlan
	f.callHeaders(t, false, "POST", path, human, payload, headers, 201, &plan)
	var op server.Operation
	f.callHeaders(t, false, "POST", "/api/v1/change-plans/"+plan.Metadata.Uid.String()+"/apply", human, map[string]any{},
		map[string]string{"Idempotency-Key": rand.Text(), "If-Match": `"` + plan.Status.Digest + `"`}, 202, &op)
	if op.Status.Phase != "Queued" {
		t.Fatal("notification test was not queued")
	}

	worker, err := postgres.OpenWorker(f.ctx, f.workerDSN, installation, 2, 10*time.Second)
	require(t, err)
	defer worker.Close()
	var notice ports.DispatchNotice
	var trust int64
	require(t, admin.QueryRow(f.ctx, `SELECT id::text, trust_generation::bigint FROM codename.outbox
WHERE org_id=$1 AND operation_id=$2`, f.org.String(), op.Metadata.Uid.String()).Scan((*stringID)(&notice.OutboxID), &trust))
	notice.OrganizationID, notice.OperationID, notice.Step, notice.TrustGeneration =
		f.org, model.OperationID(op.Metadata.Uid), 1, work.Generation(trust)
	recording := &edgeRecordedEgress{}
	dispatch := bootstrap.NotificationTests{Store: worker, Holder: newFixtureID(t), Egress: recording}
	require(t, dispatch.Handle(f.ctx, notice))
	require(t, dispatch.Handle(f.ctx, notice))
	if len(recording.requests) != 1 || recording.requests[0].Method != "POST" ||
		!bytes.Contains(recording.requests[0].Body, []byte("example.codename.notification.test")) {
		t.Fatal("test delivery did not send exactly one fixed event")
	}
	var summary server.NotificationSummary
	f.call(t, false, "GET", target, human, nil, 200, &summary)
	if summary.LastDeliveryStatus == nil || *summary.LastDeliveryStatus != "delivered" {
		t.Fatal("notification delivery result was missing")
	}
	f.call(t, false, "GET", "/api/v1/operations/"+op.Metadata.Uid.String(), human, nil, 200, &op)
	if op.Status.Phase != "Succeeded" {
		t.Fatal("delivery did not settle the operation")
	}
}

func (f *apiFixture) checkSpecInventoryApply(t *testing.T, path, human string, node, group work.ID) {
	t.Helper()
	declaration := func(kind, name string, spec map[string]any) map[string]any {
		return map[string]any{"apiVersion": "codename.example/v1alpha1", "kind": kind, "metadata": map[string]string{"name": name}, "spec": spec}
	}
	app := declaration("Application", "edge-app", map[string]any{
		"services":   map[string]any{"web": map[string]string{"type": "web", "availability": "replicated"}},
		"placements": []map[string]any{{"name": "web", "service": "web", "groupRef": group.String(), "replicas": 2}},
	})
	groupDoc := declaration("PlacementGroup", "new-group", map[string]any{
		"runtime": "docker", "targetRefs": []map[string]string{{"kind": "Server", "uid": node.String()}},
	})
	f.applySpecForTest(t, path+"/spec/plan", human, map[string]any{
		"documents": []any{app, groupDoc}, "baseGenerations": map[string]int{"Application/edge-app": 1, "PlacementGroup/new-group": 0},
	})
	oldServer := newFixtureID(t).String()
	volume := declaration("VolumeClaim", "portable-volume", map[string]any{
		"serverRef": oldServer, "size": "1Gi", "accessMode": "ReadWriteOnce",
	})
	request := map[string]any{
		"baseGenerations": map[string]int{"VolumeClaim/portable-volume": 0},
		"bundle":          map[string]any{"documents": []any{volume}, "requiredSecretKeys": []string{}},
	}
	f.callHeaders(t, false, "POST", path+"/imports/bundle/plan", human, request,
		map[string]string{"Idempotency-Key": rand.Text()}, 404, nil)
	request["referenceMap"] = []map[string]string{{"kind": "Server", "exportedRef": oldServer, "targetRef": node.String()}}
	f.applySpecForTest(t, path+"/imports/bundle/plan", human, request)

	var bundle server.Bundle
	f.call(t, false, "GET", path+"/spec/export", human, nil, 200, &bundle)
	raw, err := json.Marshal(bundle.Documents)
	require(t, err)
	if !bytes.Contains(raw, []byte(`"replicas":2`)) ||
		!bytes.Contains(raw, []byte(`"name":"new-group"`)) ||
		!bytes.Contains(raw, []byte(`"name":"portable-volume"`)) || bytes.Contains(raw, []byte(oldServer)) {
		t.Fatal("specification apply lost a reconciled declaration or mapped reference")
	}
}

func (f *apiFixture) applySpecForTest(t *testing.T, path, human string, request any) {
	t.Helper()
	var plan server.ChangePlan
	f.callHeaders(t, false, "POST", path, human, request, map[string]string{"Idempotency-Key": rand.Text()}, 201, &plan)
	f.callHeaders(t, false, "POST", "/api/v1/change-plans/"+plan.Metadata.Uid.String()+"/apply", human, map[string]any{},
		map[string]string{"Idempotency-Key": rand.Text(), "If-Match": `"` + plan.Status.Digest + `"`}, 202, &server.Operation{})
}

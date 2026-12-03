//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/codename-dev/codename/internal/client/cli"
	"github.com/codename-dev/codename/internal/gen/openapi/client"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/work"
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
	if len(second.Items) != 1 || second.Items[0].Uid == first.Items[0].Uid || second.NextPageToken != nil {
		t.Fatal("incorrect notification continuation")
	}
	f.call(t, false, "GET", org+"/tunnels?pageToken="+*first.NextPageToken, human, nil, 400, nil)
	f.call(t, false, "GET", envPath+"/routes?service=other", human, nil, 200, &server.RoutePage{})
	f.checkEdgeCLI(t, human)
	t.Run("Specs", func(t *testing.T) { f.checkEnvironmentSpecs(t, admin, app, group, envPath, human, limited) })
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

//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"encoding/json"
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

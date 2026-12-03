//go:build integration

package postgres_test

import (
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
)

func TestCrossOrganizationREST(t *testing.T) {
	ctx, dsn := testkit.Postgres(t)
	admin := connect(t, ctx, dsn)
	root, err := filepath.Abs("../../..")
	require(t, err)
	dsns := provision(t, ctx, admin, dsn)
	require(t, runCommand(t, ctx, os.Getenv("CN_TEST_GOOSE"), "-env", migrationEnv(t, dsns["migrator"], "codename_migrator"),
		"-dir", filepath.Join(root, "db/migrations"), "-table", "codename_migrations.goose_db_version", "up"))
	testAPIProcessWith(t, ctx, admin, root, dsns, false, func(f *apiFixture, installation, otherOrg work.ID, key []byte) {
		h := newHierarchyFixture(t, f, admin, installation, otherOrg, dsns["api"], key)
		h.crossOrganizationResponses(t)
	})
}

func (h *hierarchyFixture) seedScopedApplication(t *testing.T, org work.ID) (project, env, app work.ID) {
	t.Helper()
	project, env, app = newFixtureID(t), newFixtureID(t), newFixtureID(t)
	_, err := h.admin.Exec(h.ctx, "INSERT INTO codename.projects(org_id,id,name) VALUES($1,$2,'scope-project')", org, project)
	require(t, err)
	_, err = h.admin.Exec(h.ctx, "INSERT INTO codename.environments(org_id,project_id,id,name) VALUES($1,$2,$3,'scope-env')", org, project, env)
	require(t, err)
	_, err = h.admin.Exec(h.ctx, "INSERT INTO codename.applications(org_id,project_id,environment_id,id,name,spec_digest,spec) VALUES($1,$2,$3,$4,'scope-app',sha256('scope-app'),'{}')", org, project, env, app)
	require(t, err)
	return project, env, app
}

func (h *hierarchyFixture) crossOrganizationResponses(t *testing.T) {
	t.Helper()
	h.ref.ProjectID, h.ref.EnvironmentID, h.app = h.seedScopedApplication(t, h.orgID())
	org := h.other
	project, env, app := h.seedScopedApplication(t, org)
	node := newFixtureID(t)
	_, err := h.admin.Exec(h.ctx, "INSERT INTO codename.servers(org_id,id,name,roles,network_provider) VALUES($1,$2,'foreign-node','{workload}','byo')", org, node)
	require(t, err)

	ai := h.issue(t, identity.TokenSpec{Kind: identity.TokenAI, Scope: h.refAtOrg(),
		Permissions: []string{"inventory:read", "releases:write", "logs:read"}, Toolsets: []string{"deploy", "read"},
		Risk: model.RiskChange, IPs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
	pat := h.issue(t, identity.TokenSpec{Kind: identity.TokenPAT, Scope: h.refAtOrg(),
		Permissions: []string{"inventory:read", "releases:write", "logs:read"}})
	ci := h.issue(t, identity.TokenSpec{Kind: identity.TokenCI, Scope: h.ref, Application: h.app,
		Permissions: []string{"releases:write", "operations:read"}})

	appPath := "/projects/" + project.String() + "/environments/" + env.String() + "/applications/" + app.String()
	missing := newFixtureID(t)
	for _, credential := range []struct {
		name, bearer string
		status       int
		code         errcode.Code
	}{
		{"AI", ai, http.StatusNotFound, errcode.RES001},
		{"PAT", pat, http.StatusNotFound, errcode.RES001},
		{"CI", ci, http.StatusNotFound, errcode.RES001},
		{"human", h.token, http.StatusNotFound, errcode.RES001},
		{"invalid", forgedPAT(), http.StatusUnauthorized, errcode.AUTH001},
	} {
		t.Run(credential.name, func(t *testing.T) {
			for _, endpoint := range []struct {
				name, method, suffix string
				body                 any
				headers              map[string]string
			}{
				{"read", http.MethodGet, "/servers/" + node.String(), nil, nil},
				{"plan", http.MethodPost, appPath + "/restart/plan", server.RestartPlan{BaseGeneration: 1}, map[string]string{"Idempotency-Key": rand.Text()}},
				{"stream", http.MethodGet, appPath + "/logs?follow=true", nil, map[string]string{"Accept": "application/x-ndjson"}},
			} {
				t.Run(endpoint.name, func(t *testing.T) {
					prefix := "/api/v1/organizations/"
					existing := h.send(h.ctx, false, endpoint.method, prefix+org.String()+endpoint.suffix, credential.bearer, endpoint.body, endpoint.headers)
					absent := h.send(h.ctx, false, endpoint.method, prefix+missing.String()+endpoint.suffix, credential.bearer, endpoint.body, endpoint.headers)
					existingBody, existingHeaders := checkOrganizationProblem(t, existing, credential.status, credential.code)
					absentBody, absentHeaders := checkOrganizationProblem(t, absent, credential.status, credential.code)
					if !reflect.DeepEqual(existingBody, absentBody) || !reflect.DeepEqual(existingHeaders, absentHeaders) {
						t.Fatalf("responses differ: body %v / %v, headers %v / %v", existingBody, absentBody, existingHeaders, absentHeaders)
					}
				})
			}
		})
	}
}

func checkOrganizationProblem(t *testing.T, reply apiResult, status int, code errcode.Code) (map[string]any, http.Header) {
	t.Helper()
	require(t, reply.err)
	var body map[string]any
	require(t, json.Unmarshal(reply.body, &body))
	if reply.status != status || body["code"] != string(code) {
		t.Fatalf("HTTP %d %v, want HTTP %d %s", reply.status, body["code"], status, code)
	}
	headers := reply.headers.Clone()
	requestID := headers.Get("X-Request-Id")
	if requestID == "" || body["requestId"] != requestID || body["instance"] != "urn:uuid:"+requestID {
		t.Fatal("problem identifiers do not match the request header")
	}
	if (status == http.StatusUnauthorized) != (headers.Get("WWW-Authenticate") == "Bearer") {
		t.Fatal("unexpected Bearer challenge")
	}
	delete(body, "requestId")
	delete(body, "instance")
	headers.Del("X-Request-Id")
	headers.Del("Date")
	return body, headers
}

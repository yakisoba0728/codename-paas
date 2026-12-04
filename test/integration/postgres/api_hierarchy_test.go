//go:build integration

package postgres_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/client/cli"
	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/gen/openapi/client"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5"
)

func TestHierarchyREST(t *testing.T) {
	ctx, dsn := testkit.Postgres(t)
	admin := connect(t, ctx, dsn)
	root, err := filepath.Abs("../../..")
	require(t, err)
	dsns := provision(t, ctx, admin, dsn)
	migrate := func(actions ...string) {
		args := []string{"-env", migrationEnv(t, dsns["migrator"], "codename_migrator"),
			"-dir", filepath.Join(root, "db/migrations"), "-table", "codename_migrations.goose_db_version"}
		require(t, runCommand(t, ctx, os.Getenv("CN_TEST_GOOSE"), append(args, actions...)...))
	}
	migrate("up")
	checkRegistry(t, ctx, admin)
	testAPIProcessWith(t, ctx, admin, root, dsns, false, func(f *apiFixture, installation, otherOrg work.ID, key []byte) {
		fixture := newHierarchyFixture(t, f, admin, installation, otherOrg, dsns["api"], key)
		fixture.test(t)
	})
	migrate("down-to", "10")
	migrate("up")
	var progress int
	require(t, admin.QueryRow(ctx, "SELECT count(*) FROM codename.observation_stream_entries WHERE phase IS NOT NULL").Scan(&progress))
	if progress == 0 {
		t.Fatal("migration did not backfill existing operation progress")
	}

}

type hierarchyFixture struct {
	*apiFixture
	admin                                                   *pgx.Conn
	ref                                                     model.ScopeRef
	other, app, placement                                   work.ID
	token, readOnly, org, project, environment, application string
	ai                                                      string
	backend                                                 *postgres.IdentityStore
	auth                                                    *identity.Service
	clock                                                   *testClock
	session                                                 ports.HumanSession
	principal                                               ports.Principal
	nextStep                                                int64
}

func newHierarchyFixture(t *testing.T, f *apiFixture, admin *pgx.Conn, installation, otherOrg work.ID, dsn string, keyBytes []byte) *hierarchyFixture {
	t.Helper()
	var login server.MFAChallenge
	f.call(t, false, "POST", "/api/v1/auth/login", "", map[string]string{"account": apiAccount, "password": f.password}, 200, &login)
	var session server.SessionIssued
	f.call(t, false, "POST", "/api/v1/auth/login/verify", "", map[string]string{
		"challengeToken": login.ChallengeToken, "totp": f.code(f.step),
	}, 200, &session)

	ctx := f.ctx
	store, err := postgres.Open(ctx, dsn, postgres.API, 4)
	require(t, err)
	t.Cleanup(store.Close)
	key := secretvalue.New(keyBytes)
	t.Cleanup(key.Destroy)
	backend, err := postgres.NewIdentityStore(store, installation, key)
	require(t, err)
	testTime := &testClock{now: time.Now()}
	auth, err := identity.New(backend, testTime, id.Random{}, installation, key)
	require(t, err)
	credential := secretvalue.New([]byte(session.SessionToken))
	defer credential.Destroy()
	human, err := auth.AuthenticateSession(ctx, credential)
	require(t, err)
	principal, err := model.NewSubject(human.Subject, model.SubjectHuman)
	require(t, err)
	h := &hierarchyFixture{apiFixture: f, admin: admin, backend: backend, principal: principal, auth: auth,
		ref:   model.ScopeRef{InstallationID: installation, OrganizationID: f.org},
		other: otherOrg, token: session.SessionToken, clock: testTime, session: human, nextStep: f.step + 1,
		org: "/api/v1/organizations/" + f.org.String()}
	h.readOnly = h.issue(t, identity.TokenSpec{Kind: identity.TokenPAT, Scope: h.ref, Permissions: []string{"organizations:read"}})
	return h
}

func (h *hierarchyFixture) issue(t *testing.T, spec identity.TokenSpec) string {
	t.Helper()
	kind := work.ScopeOrganization
	if spec.Scope.EnvironmentID != (work.ID{}) {
		kind = work.ScopeEnvironment
	}
	scope, err := model.NewTenantScope(h.principal, kind, spec.Scope)
	require(t, err)
	h.clock.now = time.Unix(h.nextStep*30, 0)
	ctx := h.backend.WithSession(ports.WithRequestID(h.ctx, model.RequestID(newFixtureID(t))), h.session)
	value := h.issueScopedToken(t, ctx, h.backend, h.auth, scope, h.session, spec, h.nextStep)
	defer value.Value.Destroy()
	h.nextStep++
	var token string
	require(t, value.Value.Reveal(func(data []byte) error { token = string(data); return nil }))
	return token
}

func (h *hierarchyFixture) prove(t *testing.T, intent ports.ActionIntent) string {
	t.Helper()
	h.clock.now = time.Unix(h.nextStep*30, 0)
	ctx := h.backend.WithSession(ports.WithRequestID(h.ctx, model.RequestID(newFixtureID(t))), h.session)
	value := h.proveIntent(t, ctx, h.auth, h.session, intent, h.nextStep)
	h.nextStep++
	defer value.Destroy()
	var token string
	require(t, value.Reveal(func(data []byte) error { token = strings.TrimPrefix(string(data), "cdn_step_"); return nil }))
	return token
}

func (h *hierarchyFixture) plan(t *testing.T, path, token string, input any, status int) server.ChangePlan {
	t.Helper()
	var plan server.ChangePlan
	var out any
	if status == 201 {
		out = &plan
	}
	h.callHeaders(t, false, "POST", path, token, input, map[string]string{"Idempotency-Key": rand.Text()}, status, out)
	return plan
}

func (h *hierarchyFixture) apply(t *testing.T, plan server.ChangePlan, token, proof string, approval *server.UID, status int) server.Operation {
	t.Helper()
	headers := map[string]string{"If-Match": `"` + plan.Status.Digest + `"`, "Idempotency-Key": rand.Text()}
	if proof != "" {
		headers["Codename-Step-Up"] = proof
	}
	var applied server.Operation
	var out any
	if status == 202 {
		out = &applied
	}
	h.callHeaders(t, false, "POST", "/api/v1/change-plans/"+plan.Metadata.Uid.String()+"/apply", token,
		server.ApplyInput{ApprovalRef: approval}, headers, status, out)
	return applied
}

func (h *hierarchyFixture) test(t *testing.T) {
	t.Helper()
	t.Run("Organization", h.organization)
	t.Run("Projects", h.projects)
	t.Run("Environments", h.environments)
	t.Run("Applications", h.applications)
	t.Run("OperationsAndEvents", h.operations)
	t.Run("ApplicationUpdates", h.applicationUpdates)
	t.Run("RunningCancellation", h.runningCancellation)
	t.Run("HeldReasons", h.heldReasons)
	t.Run("TokensAndAudit", h.tokensAndAudit)
	t.Run("OrganizationAI", h.organizationAI)
	t.Run("LiveScaleAcceptance", h.liveScaleAcceptance)
}

func (h *hierarchyFixture) organization(t *testing.T) {
	var organizations server.OrganizationPage
	h.call(t, false, "GET", "/api/v1/organizations", h.readOnly, nil, 200, &organizations)
	if len(organizations.Items) != 1 || work.ID(organizations.Items[0].Metadata.Uid) != h.orgID() {
		t.Fatal("unexpected organizations")
	}
	h.call(t, false, "GET", h.org, h.token, nil, 200, &server.Organization{})
	h.call(t, false, "GET", "/api/v1/organizations/"+h.other.String(), h.token, nil, 404, nil)
	h.call(t, false, "GET", "/api/v1/organizations", "", nil, 401, nil)
	h.call(t, false, "GET", "/api/v1/organizations?pageSize=101", h.token, nil, 400, nil)
	h.call(t, false, "GET", "/api/v1/organizations/invalid", h.token, nil, 400, nil)
	var stdout, stderr bytes.Buffer
	status := cli.Run(h.ctx, []string{"org", "list", "--server", strings.Replace(h.origin, "http:", "https:", 1), "--output", "json"}, cli.Options{
		Getenv: func(key string) string {
			if key == "CODENAME_SERVER" {
				return strings.Replace(h.origin, "http:", "https:", 1)
			}
			if key == "CODENAME_TOKEN" {
				return h.readOnly
			}
			return ""
		},
		Stdout: &stdout, Stderr: &stderr,
		NewClient: func(_ context.Context, _ cli.Connection) (client.ClientInterface, error) {
			return client.NewClient(h.origin, client.WithRequestEditorFn(func(_ context.Context, req *http.Request) error {
				req.Header.Set("Authorization", "Bearer "+h.readOnly)
				return nil
			}))
		},
	})
	if status != 0 || !strings.Contains(stdout.String(), h.orgID().String()) {
		t.Fatalf("CLI org list failed: %s", stderr.String())
	}
}

func (h *hierarchyFixture) orgID() work.ID { return h.ref.OrganizationID }

func (h *hierarchyFixture) projects(t *testing.T) {
	path := h.org + "/projects"
	first := h.plan(t, path+"/plan", h.token, server.NamedPlan{Name: "rest-project"}, 201)
	h.apply(t, first, h.token, "", nil, 202)
	other := h.plan(t, path+"/plan", h.token, server.NamedPlan{Name: "rest-secondary"}, 201)
	h.apply(t, other, h.token, "", nil, 202)
	h.ref.ProjectID = work.ID(first.Metadata.Uid)
	h.project = path + "/" + h.ref.ProjectID.String()

	var page, next server.ProjectPage
	h.call(t, false, "GET", path+"?pageSize=1", h.token, nil, 200, &page)
	if len(page.Items) != 1 || page.NextPageToken == nil {
		t.Fatal("missing project page token")
	}
	h.call(t, false, "GET", path+"?pageSize=1&pageToken="+*page.NextPageToken, h.token, nil, 200, &next)
	if len(next.Items) != 1 || next.Items[0].Metadata.Uid == page.Items[0].Metadata.Uid {
		t.Fatal("project page repeated a row")
	}
	h.call(t, false, "GET", "/api/v1/organizations?pageToken="+*page.NextPageToken, h.token, nil, 400, nil)
	h.call(t, false, "GET", h.project, h.token, nil, 200, &server.Project{})
	h.call(t, false, "GET", h.project, h.readOnly, nil, 404, nil)
	h.call(t, false, "GET", path, h.readOnly, nil, 404, nil)
	h.call(t, false, "GET", path+"/"+newFixtureID(t).String(), h.token, nil, 404, nil)
	h.plan(t, path+"/plan", h.readOnly, server.NamedPlan{Name: "denied"}, 404)
	h.plan(t, path+"/plan", h.token, server.NamedPlan{Name: "Bad Label"}, 422)
	h.plan(t, path+"/plan", h.token, server.NamedPlan{Name: "rest-project"}, 409)

	h.ai = h.issue(t, identity.TokenSpec{Kind: identity.TokenAI, Scope: h.refAtOrg(), Permissions: []string{"projects:write"},
		Toolsets: []string{"config"}, Risk: model.RiskChange, IPs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
	planned := h.plan(t, path+"/plan", h.ai, server.NamedPlan{Name: "ai-reviewed"}, 201)
	h.apply(t, planned, h.ai, "", nil, 403)
	var approvals server.ApprovalPage
	h.call(t, false, "GET", h.org+"/approvals", h.token, nil, 200, &approvals)
	var approval server.UID
	for _, item := range approvals.Items {
		if item.Spec.PlanRef == planned.Metadata.Uid {
			approval = item.Metadata.Uid
		}
	}
	digest, err := plans.ParseIfMatch(`"` + planned.Status.Digest + `"`)
	require(t, err)
	intent, err := plans.ApprovalIntent(h.refAtOrg(), []plans.ApprovalItem{{ID: work.ID(approval), PlanID: model.PlanID(planned.Metadata.Uid), Digest: digest}}, false)
	require(t, err)
	h.callHeaders(t, false, "POST", h.org+"/approvals/"+approval.String()+"/approve", h.token, map[string]string{},
		map[string]string{"If-Match": plans.ETag(digest), "Idempotency-Key": rand.Text(), "Codename-Step-Up": h.prove(t, intent)}, 200, nil)
	h.apply(t, planned, h.ai, "", &approval, 202)
}

func (h *hierarchyFixture) refAtOrg() model.ScopeRef {
	return model.ScopeRef{InstallationID: h.ref.InstallationID, OrganizationID: h.ref.OrganizationID}
}

func (h *hierarchyFixture) environments(t *testing.T) {
	path := h.project + "/environments"
	create := h.plan(t, path+"/plan", h.token, server.EnvironmentPlan{Name: "rest-dev"}, 201)
	h.apply(t, create, h.token, "", nil, 202)
	h.ref.EnvironmentID = work.ID(create.Metadata.Uid)
	h.environment = path + "/" + h.ref.EnvironmentID.String()
	var env server.Environment
	h.call(t, false, "GET", h.environment, h.token, nil, 200, &env)
	if !env.Spec.AiPolicy.Protected {
		t.Fatal("environment started unprotected")
	}
	h.call(t, false, "GET", path, h.token, nil, 200, &server.EnvironmentPage{})
	h.call(t, false, "GET", path, h.readOnly, nil, 404, nil)
	h.call(t, false, "GET", h.environment, h.readOnly, nil, 404, nil)
	h.call(t, false, "GET", path+"/"+newFixtureID(t).String(), h.token, nil, 404, nil)
	h.plan(t, path+"/plan", h.readOnly, server.EnvironmentPlan{Name: "denied"}, 404)
	h.plan(t, h.org+"/projects/"+newFixtureID(t).String()+"/environments/plan", h.token, server.EnvironmentPlan{Name: "unrelated"}, 404)
	h.plan(t, path+"/plan", h.token, server.EnvironmentPlan{Name: "Bad Label"}, 422)
	policy := server.AIPolicyPlan{BaseGeneration: env.Metadata.Generation,
		AiPolicy: server.AIPolicy{Protected: false, ConfirmationTokenRisks: []server.AIPolicyConfirmationTokenRisks{}}}
	policyPath := h.environment + "/ai-policy/plan"
	planned := h.plan(t, policyPath, h.token, policy, 201)
	h.plan(t, policyPath, h.readOnly, policy, 404)
	h.plan(t, policyPath, h.token, map[string]any{"baseGeneration": 1}, 422)
	h.apply(t, planned, h.token, "", nil, 403)
	h.apply(t, planned, h.token, h.applyProof(t, planned, h.ref, h.ref.EnvironmentID), nil, 202)
	h.call(t, false, "GET", h.environment, h.token, nil, 200, &env)
	if env.Spec.AiPolicy.Protected || env.Metadata.Generation != 2 {
		t.Fatal("AI policy was not applied")
	}
}

func (h *hierarchyFixture) applyProof(t *testing.T, view server.ChangePlan, ref model.ScopeRef, target work.ID) string {
	t.Helper()
	digest, err := plans.ParseIfMatch(`"` + view.Status.Digest + `"`)
	require(t, err)
	intent, err := plans.ApplyIntent(model.ChangePlan{ID: model.PlanID(view.Metadata.Uid), Digest: digest}, plans.Metadata{
		Resource: ports.ScopedResource{Scope: ref, Resource: work.ResourceRef{ID: target}},
	}, work.ID{})
	require(t, err)
	return h.prove(t, intent)
}

func (h *hierarchyFixture) applications(t *testing.T) {
	h.app = newFixtureID(t)
	h.application = h.environment + "/applications/" + h.app.String()
	org, project, env := h.orgID(), h.ref.ProjectID, h.ref.EnvironmentID
	group := newFixtureID(t)
	spec := map[string]any{
		"services":   map[string]any{"deploy-web": map[string]string{"type": "http", "availability": "replicated"}},
		"placements": []map[string]any{{"name": "default", "service": "deploy-web", "groupRef": group, "replicas": 1}},
	}
	body, err := json.Marshal(spec)
	require(t, err)
	_, err = h.admin.Exec(h.ctx,
		`INSERT INTO codename.applications (org_id,project_id,environment_id,id,name,spec_digest,spec)
VALUES ($1,$2,$3,$4,'rest-app',sha256('hierarchy-fixture'),$5)`, org, project, env, h.app, body)
	require(t, err)
	seedReleaseProcess(t, h.ctx, h.admin, h.ref, h.app, h.session)
	require(t, h.admin.QueryRow(h.ctx,
		"SELECT id::text FROM codename.placements WHERE org_id=$1 AND application_id=$2 AND name='default'", org, h.app).
		Scan((*stringID)(&h.placement)))
	_, err = h.admin.Exec(h.ctx, `UPDATE codename.applications SET spec=jsonb_set(spec, '{placements,0,groupRef}',
to_jsonb((SELECT group_id FROM codename.placements WHERE org_id=$1 AND id=$2))) WHERE org_id=$1 AND id=$3`, org, h.placement, h.app)
	require(t, err)
	h.call(t, false, "GET", h.environment+"/applications", h.token, nil, 200, &server.ApplicationPage{})
	h.call(t, false, "GET", h.environment+"/applications", h.readOnly, nil, 404, nil)
	h.call(t, false, "GET", h.application, h.token, nil, 200, &server.Application{})
	h.call(t, false, "GET", h.application, h.readOnly, nil, 404, nil)
	h.call(t, false, "GET", h.environment+"/applications/"+newFixtureID(t).String(), h.token, nil, 404, nil)
	h.call(t, false, "GET", h.environment+"/applications/not-a-uuid", h.token, nil, 400, nil)

	scale := server.ScalePlan{BaseGeneration: 1, PlacementRef: server.UID(h.placement), Replicas: 2}
	scalePath := h.application + "/scale/plan"
	h.plan(t, scalePath, h.readOnly, scale, 404)
	invalid := scale
	invalid.Replicas = 101
	h.plan(t, scalePath, h.token, invalid, 422)
	h.plan(t, h.environment+"/applications/"+newFixtureID(t).String()+"/scale/plan", h.token, scale, 404)
	planned := h.plan(t, scalePath, h.token, scale, 201)
	h.apply(t, planned, h.token, "", nil, 409)
	deletion := h.plan(t, h.application+"/delete/plan", h.token, server.BaseGeneration{BaseGeneration: 1}, 201)
	h.apply(t, deletion, h.token, h.applyProof(t, deletion, h.ref, h.app), nil, 409)
}

func (h *hierarchyFixture) applicationUpdates(t *testing.T) {
	scale := server.ScalePlan{BaseGeneration: 1, PlacementRef: server.UID(h.placement), Replicas: 2}
	scalePath := h.application + "/scale/plan"
	planned := h.plan(t, scalePath, h.token, scale, 201)
	h.apply(t, planned, h.token, "", nil, 202)
	var app server.Application
	h.call(t, false, "GET", h.application, h.token, nil, 200, &app)
	if len(app.Spec.Placements) != 1 || app.Spec.Placements[0].Replicas != 2 || app.Metadata.Generation != 2 {
		t.Fatal("scale did not update the application spec")
	}
	h.plan(t, scalePath, h.token, scale, 409)
	scale.BaseGeneration, scale.Replicas = 2, 0
	stop := h.plan(t, scalePath, h.token, scale, 201)
	if stop.Status.Risk != "destructive" {
		t.Fatal("scale-to-zero did not receive destructive risk")
	}

	h.checkLogs(t)
	deletePath := h.application + "/delete/plan"
	base := server.BaseGeneration{BaseGeneration: 2}
	h.plan(t, deletePath, h.readOnly, base, 404)
	h.plan(t, deletePath, h.token, server.BaseGeneration{BaseGeneration: -1}, 422)
	h.plan(t, h.environment+"/applications/"+newFixtureID(t).String()+"/delete/plan", h.token, base, 404)
	deletion := h.plan(t, deletePath, h.token, base, 201)
	h.apply(t, deletion, h.token, "", nil, 403)
	h.apply(t, deletion, h.token, h.applyProof(t, deletion, h.ref, h.app), nil, 202)
	h.call(t, false, "GET", h.application, h.token, nil, 404, nil)
}

func (h *hierarchyFixture) checkLogs(t *testing.T) {
	t.Helper()
	logs := h.application + "/logs"
	var agent work.ID
	require(t, h.admin.QueryRow(h.ctx, "SELECT id::text FROM codename.agents WHERE org_id=$1 ORDER BY id LIMIT 1", h.orgID()).
		Scan((*stringID)(&agent)))
	epoch := newFixtureID(t)
	_, err := h.admin.Exec(h.ctx, `INSERT INTO codename.logs (org_id,agent_id,spool_epoch,spool_offset,stream_type,application_id,
service_id,project_id,environment_id,observed_at,safe_text)
SELECT org_id,$1,$2,offset_value,'runtime',application_id,id,project_id,environment_id,clock_timestamp(),'fixture log'
FROM codename.services CROSS JOIN (VALUES (1), (3)) offsets(offset_value)
WHERE org_id=$3 AND application_id=$4 ORDER BY offset_value`, agent, epoch, h.orgID(), h.app)
	require(t, err)
	_, err = h.admin.Exec(h.ctx, `INSERT INTO codename.log_spool_offsets (org_id,agent_id,spool_epoch,next_offset)
VALUES ($1,$2,$3,4)`, h.orgID(), agent, epoch)
	require(t, err)
	_, err = h.admin.Exec(h.ctx, `INSERT INTO codename.log_gaps (org_id,agent_id,spool_epoch,start_offset,end_offset,reason,observed_at)
VALUES ($1,$2,$3,2,3,'spool-limit',clock_timestamp())`, h.orgID(), agent, epoch)
	require(t, err)
	var page server.LogPage
	h.call(t, false, "GET", logs, h.token, nil, 200, &page)
	if page.Gaps == nil || len(*page.Gaps) != 1 || (*page.Gaps)[0].Reason != "spool-limit" {
		t.Fatal("log page omitted the spool gap")
	}
	if len(page.Items) != 2 || page.Items[0].Entry.Text != "fixture log" || !page.Items[0].Entry.Untrusted {
		t.Fatal("log page lost its safe, untrusted record")
	}
	h.call(t, false, "GET", logs+"?service=missing", h.token, nil, 404, nil)
	h.call(t, false, "GET", logs, h.readOnly, nil, 404, nil)
	h.call(t, false, "GET", logs+"?follow=true", h.token, nil, 400, nil)
	h.call(t, false, "GET", logs+"?cursor=invalid", h.token, nil, 400, nil)
	response := h.send(h.ctx, false, "GET", logs, h.token, nil, map[string]string{"Accept": "application/x-ndjson"})
	require(t, response.err)
	if response.status != 200 || response.headers.Get("Content-Type") != "application/x-ndjson" ||
		!bytes.Contains(response.body, []byte(`"kind":"log"`)) || !bytes.HasSuffix(response.body, []byte("\n")) {
		t.Fatalf("expected NDJSON logs, got %d: %s", response.status, response.body)
	}
	resume := h.send(h.ctx, false, "GET", logs+"?cursor="+page.Items[0].Cursor, h.token, nil,
		map[string]string{"Accept": "application/json"})
	require(t, resume.err)
	var resumed server.LogPage
	require(t, json.Unmarshal(resume.body, &resumed))
	if resume.status != 200 || len(resumed.Items) != 1 {
		t.Fatal("log cursor did not resume after the last received line")
	}
	_, err = h.admin.Exec(h.ctx, "DELETE FROM codename.logs WHERE org_id=$1 AND application_id=$2", h.orgID(), h.app)
	require(t, err)
	api := h.streamClient(t, "application/json")
	expired, err := api.GetAppLogsWithResponse(h.ctx, client.UID(h.orgID()), client.UID(h.ref.ProjectID),
		client.UID(h.ref.EnvironmentID), client.UID(h.app), &client.GetAppLogsParams{Cursor: &page.Items[0].Cursor})
	require(t, err)
	assertExpiredStreamCursor(t, expired.HTTPResponse, expired.Body, expired.GetApplicationproblemJSON410())
}

func (h *hierarchyFixture) streamClient(t *testing.T, accept string) *client.ClientWithResponses {
	t.Helper()
	api, err := client.NewClientWithResponses(h.origin, client.WithHTTPClient(h.management),
		client.WithRequestEditorFn(func(_ context.Context, req *http.Request) error {
			req.Header.Set("Authorization", "Bearer "+h.token)
			req.Header.Set("Accept", accept)
			return nil
		}))
	require(t, err)
	return api
}

func assertExpiredStreamCursor(t *testing.T, response *http.Response, body []byte, expired *client.StreamCursorGone) {
	t.Helper()
	if response.StatusCode != http.StatusGone || response.Header.Get("Content-Type") != "application/problem+json" {
		t.Fatalf("expired cursor returned HTTP %d, content type %q", response.StatusCode, response.Header.Get("Content-Type"))
	}
	if expired == nil {
		t.Fatal("generated client did not decode StreamCursorGone")
	}
	var wire errcode.Problem
	require(t, json.Unmarshal(body, &wire))
	if expired.Code != string(errcode.STREAM001) || expired.Code != string(wire.Code) ||
		expired.Status != response.StatusCode || expired.Status != wire.Status ||
		expired.FirstAvailableCursor == "" || expired.FirstAvailableCursor != wire.FirstAvailableCursor {
		t.Fatalf("decoded StreamCursorGone did not match HTTP response: %+v", expired)
	}
}

func (h *hierarchyFixture) operations(t *testing.T) {
	org, app := h.orgID(), h.app
	var operation work.ID
	require(t, h.admin.QueryRow(h.ctx, "SELECT id::text FROM codename.operations WHERE org_id=$1 AND subject_id=$2 AND phase='Queued'", org, app).
		Scan((*stringID)(&operation)))
	_, err := h.admin.Exec(h.ctx, "INSERT INTO codename.operation_index (id,org_id) VALUES($1,$2)", operation, org)
	require(t, err)
	path := "/api/v1/operations/" + operation.String()
	h.checkStreamRevocation(t, path)
	opList, events := "/api/v1/operations?applicationRef="+app.String(), "/api/v1/events?applicationRef="+app.String()
	var ops server.OperationPage
	h.call(t, false, "GET", opList, h.token, nil, 200, &ops)
	if len(ops.Items) < 1 {
		t.Fatal("operation filter omitted the application")
	}
	var timeline server.CloudEventPage
	h.call(t, false, "GET", events, h.token, nil, 200, &timeline)
	if len(timeline.Items) < 1 {
		t.Fatal("timeline omitted lifecycle events")
	}
	h.call(t, false, "GET", opList, h.readOnly, nil, 404, nil)
	h.call(t, false, "GET", events, h.readOnly, nil, 404, nil)
	h.call(t, false, "GET", "/api/v1/events?scope=installation", h.token, nil, 404, nil)
	h.call(t, false, "GET", "/api/v1/operations?scope=installation", h.token, nil, 404, nil)
	h.call(t, false, "GET", opList+"&phase=invalid", h.token, nil, 400, nil)
	h.call(t, false, "GET", events+"&pageToken=bad", h.token, nil, 400, nil)

	cancelPath := path + "/cancel/plan"
	base := server.BaseGeneration{BaseGeneration: 1}
	h.plan(t, cancelPath, h.readOnly, base, 404)
	h.plan(t, "/api/v1/operations/"+newFixtureID(t).String()+"/cancel/plan", h.token, base, 404)
	h.plan(t, cancelPath, h.token, server.BaseGeneration{BaseGeneration: -1}, 422)
	cancel := h.plan(t, cancelPath, h.token, base, 201)
	h.apply(t, cancel, h.token, "", nil, 202)
	var cancelled server.Operation
	h.call(t, false, "GET", path, h.token, nil, 200, &cancelled)
	if cancelled.Status.Phase != "Cancelled" {
		t.Fatal("queued operation did not cancel")
	}
	h.call(t, false, "GET", "/api/v1/operations/"+newFixtureID(t).String()+"/stream", h.token, nil, 404, nil)
	h.call(t, false, "GET", path+"/stream", h.readOnly, nil, 404, nil)
	h.call(t, false, "GET", path+"/stream?limit=0", h.token, nil, 400, nil)
	response := h.send(h.ctx, false, "GET", path+"/stream?includeLogs=true", h.token, nil, map[string]string{"Accept": "application/x-ndjson"})
	require(t, response.err)
	if response.status != 200 || !bytes.Contains(response.body, []byte(`"phase":"Cancelled"`)) ||
		!bytes.Contains(response.body, []byte(`"reason":"complete"`)) {
		t.Fatalf("operation stream returned %d: %s", response.status, response.body)
	}
	h.checkExpiredOperationCursor(t, operation, response.body)

}

func (h *hierarchyFixture) checkExpiredOperationCursor(t *testing.T, operation work.ID, stream []byte) {
	t.Helper()
	first, _, _ := bytes.Cut(stream, []byte("\n"))
	var progress struct {
		Cursor string `json:"cursor"`
	}
	require(t, json.Unmarshal(first, &progress))
	if progress.Cursor == "" {
		t.Fatal("operation progress omitted a resumable cursor")
	}
	_, err := h.admin.Exec(h.ctx, "DELETE FROM codename.observation_stream_entries WHERE org_id=$1 AND operation_id=$2",
		h.orgID(), operation)
	require(t, err)
	api := h.streamClient(t, "application/x-ndjson")
	expired, err := api.StreamOperationWithResponse(h.ctx, client.UID(operation),
		&client.StreamOperationParams{IncludeLogs: new(true), Cursor: &progress.Cursor})
	require(t, err)
	assertExpiredStreamCursor(t, expired.HTTPResponse, expired.Body, expired.GetApplicationproblemJSON410())
}

func (h *hierarchyFixture) checkStreamRevocation(t *testing.T, path string) {
	t.Helper()
	token := h.issue(t, identity.TokenSpec{Kind: identity.TokenPAT, Scope: h.ref,
		Permissions: []string{"operations:read"}})
	h.call(t, false, "GET", path+"/stream?includeLogs=true", token, nil, 404, nil)
	raw := secretvalue.New([]byte(token))
	defer raw.Destroy()
	credential, err := h.auth.AuthenticateToken(h.ctx, identity.TokenPAT, raw, netip.MustParseAddr("127.0.0.1"))
	require(t, err)
	req, err := http.NewRequestWithContext(h.ctx, http.MethodGet, h.origin+path+"/stream", nil)
	require(t, err)
	req.Header.Set("Accept", "application/x-ndjson")
	req.Header.Set("Authorization", "Bearer "+token)
	response, err := h.management.Do(req)
	require(t, err)
	defer func() { _ = response.Body.Close() }()
	lines := bufio.NewScanner(response.Body)
	if response.StatusCode != 200 || !lines.Scan() || !bytes.Contains(lines.Bytes(), []byte(`"phase":"Queued"`)) {
		t.Fatal("operation stream did not flush progress before completion")
	}
	_, err = h.admin.Exec(h.ctx, "UPDATE codename.api_tokens SET revoked_at=clock_timestamp() WHERE org_id=$1 AND id=$2",
		h.orgID(), work.ID(credential.Principal.ID()))
	require(t, err)
	if !lines.Scan() || !bytes.Contains(lines.Bytes(), []byte(`"reason":"revoked"`)) || lines.Scan() {
		t.Fatal("revoked credential kept the operation stream open")
	}
	require(t, lines.Err())
}

func (h *hierarchyFixture) tokensAndAudit(t *testing.T) {
	for _, entry := range []struct{ path, filter string }{{"/tokens", "?kind=pat"}, {"/audit", "?action=planAppDelete"}} {
		path := h.org + entry.path
		result := h.send(h.ctx, false, "GET", path+entry.filter, h.token, nil, nil)
		require(t, result.err)
		var page struct{ Items []json.RawMessage }
		require(t, json.Unmarshal(result.body, &page))
		if result.status != 200 || len(page.Items) == 0 || bytes.Contains(result.body, []byte(h.readOnly)) {
			t.Fatalf("metadata list %s returned %d without its expected safe rows", entry.path, result.status)
		}
		h.call(t, false, "GET", path, h.readOnly, nil, 404, nil)
		h.call(t, false, "GET", "/api/v1/organizations/"+h.other.String()+entry.path, h.token, nil, 404, nil)
		h.call(t, false, "GET", path+"?pageToken=bad", h.token, nil, 400, nil)
	}
}

func (h *hierarchyFixture) organizationAI(t *testing.T) {
	input := server.BaseGeneration{BaseGeneration: 1}
	disable := h.org + "/ai/disable"
	headers := map[string]string{"Idempotency-Key": rand.Text()}
	var off, replay server.AIDisabled
	h.callHeaders(t, false, "POST", disable, h.token, input, headers, 200, &off)
	h.callHeaders(t, false, "POST", disable, h.token, input, headers, 200, &replay)
	if !off.Disabled || off.PolicyGeneration != replay.PolicyGeneration {
		t.Fatal("AI disable replay did not preserve the result")
	}
	h.plan(t, h.org+"/projects/plan", h.ai, server.NamedPlan{Name: "disabled-ai"}, 403)
	h.callHeaders(t, false, "POST", disable, h.readOnly, input, headers, 404, nil)
	h.callHeaders(t, false, "POST", "/api/v1/organizations/"+h.other.String()+"/ai/disable", h.token, input, headers, 404, nil)
	h.callHeaders(t, false, "POST", disable, h.token, server.BaseGeneration{BaseGeneration: -1}, headers, 422, nil)
	h.callHeaders(t, false, "POST", disable, h.token, server.BaseGeneration{BaseGeneration: 2}, headers, 409, nil)

	enable := h.org + "/ai/enable"
	input.BaseGeneration = int(off.PolicyGeneration)
	headers = map[string]string{"Idempotency-Key": rand.Text(), "Codename-Step-Up": strings.Repeat("A", 43)}
	h.callHeaders(t, false, "POST", enable, h.token, input, headers, 403, nil)
	h.callHeaders(t, false, "POST", enable, h.readOnly, input, headers, 404, nil)
	h.callHeaders(t, false, "POST", "/api/v1/organizations/"+h.other.String()+"/ai/enable", h.token, input, headers, 404, nil)
	h.callHeaders(t, false, "POST", enable, h.token, server.BaseGeneration{BaseGeneration: -1}, headers, 422, nil)
	payload, err := json.Marshal(input)
	require(t, err)
	headers["Codename-Step-Up"] = h.prove(t, ports.ActionIntent{Action: "enableAI", Digest: sha256.Sum256(payload),
		Resource: ports.ScopedResource{Scope: h.refAtOrg(), Resource: work.ResourceRef{ID: h.orgID()}}})
	var on server.AIDisabled
	h.callHeaders(t, false, "POST", enable, h.token, input, headers, 200, &on)
	if on.Disabled || on.PolicyGeneration != off.PolicyGeneration {
		t.Fatal("AI enable changed the policy generation")
	}
}

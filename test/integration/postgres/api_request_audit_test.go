//go:build integration

package postgres_test

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestPostgresRequestAudit(t *testing.T) {
	ctx, dsn := testkit.Postgres(t)
	admin := connect(t, ctx, dsn)
	dsns := provision(t, ctx, admin, dsn)
	envfile := migrationEnv(t, dsns["migrator"], "codename_migrator")
	migrations, err := filepath.Abs("../../../db/migrations")
	require(t, err)
	require(t, runCommand(t, ctx, os.Getenv("CN_TEST_GOOSE"), "-env", envfile, "-dir", migrations,
		"-table", "codename_migrations.goose_db_version", "-timeout", "30s", "up"))
	f := startSupplyFixture(t, ctx, admin, dsns, nil)
	t.Run("Placement", f.checkRequestPlacement)
	t.Run("AIPolicy", f.checkAIPolicyAudit)
	t.Run("StandaloneDenial", f.checkStandalonePlanDenial)
	t.Run("401", f.checkAuthenticationAudit)
	t.Run("RLS", func(t *testing.T) { f.checkAuditRLS(t, dsns["api"]) })
}

func (f *supplyFixture) auditRequest(t *testing.T, method, path, token string, body any, headers map[string]string, status int) string {
	t.Helper()
	res := f.send(f.ctx, false, method, path, token, body, headers)
	require(t, res.err)
	if res.status != status {
		t.Fatalf("%s %s returned %d, want %d: %s", method, path, res.status, status, res.body)
	}
	return res.headers.Get("X-Request-Id")
}

func (f *supplyFixture) checkRequestPlacement(t *testing.T) {
	scope := model.ScopeRef{InstallationID: f.installation, OrganizationID: f.org}
	bearer := f.issueSupplyCredential(t, identity.TokenSpec{Kind: identity.TokenPAT, Scope: scope,
		Permissions: []string{"projects:read", "audit:read"}}, map[string]any{"kind": "pat", "scopes": []string{"projects:read", "audit:read"}})
	for _, target := range []work.ID{f.app, newFixtureID(t)} {
		path := f.envPath + "/applications/" + target.String()
		request := f.auditRequest(t, http.MethodGet, path, bearer, nil, nil, 404)
		f.checkAuditRow(t, request, "getApp", errcode.RES001, map[string]string{
			"orgId": f.org.String(), "projectId": f.project.String(), "environmentId": f.environment.String(), "appId": target.String(),
		})
	}
	for _, org := range []work.ID{f.other, newFixtureID(t)} {
		request := f.auditRequest(t, http.MethodGet, "/api/v1/organizations/"+org.String(), f.bearer, nil, nil, 404)
		f.checkInstallationOnly(t, request, "getOrg")
	}
	f.checkHistoryAuditScope(t)
	missingPlan := "/api/v1/change-plans/" + newFixtureID(t).String()
	f.checkInstallationOnly(t, f.auditRequest(t, http.MethodGet, missingPlan, f.bearer, nil, nil, 404), "getChangePlan")

	input := server.BuildPoolPlan{Name: "audit-pool", Spec: server.BuildPoolSpec{
		Architecture: "amd64", MaxConcurrent: 2, ServerRefs: []server.UID{server.UID(f.builder)},
	}}
	var plan server.ChangePlan
	f.callHeaders(t, false, http.MethodPost, f.orgPath+"/build-pools/plan", f.bearer, input,
		map[string]string{"Idempotency-Key": rand.Text()}, 201, &plan)
	planID := work.ID(plan.Metadata.Uid).String()
	request := f.auditRequest(t, http.MethodPost, "/api/v1/change-plans/"+planID+"/apply", f.bearer, map[string]string{},
		map[string]string{"If-Match": `"sha256:` + strings.Repeat("1", 64) + `"`, "Idempotency-Key": rand.Text()}, 412)
	f.checkAuditRow(t, request, "applyChangePlan", errcode.PLAN001, map[string]string{"planId": planID})
	var page server.AuditEntryPage
	f.call(t, false, http.MethodGet, f.orgPath+"/audit?action=applyChangePlan", bearer, nil, 200, &page)
	if len(page.Items) != 1 || page.Items[0].Code == nil || *page.Items[0].Code != string(errcode.PLAN001) {
		t.Fatalf("organization audit did not expose the response decision: %+v", page.Items)
	}

	f.auditRequest(t, http.MethodPost, f.orgPath+"/tokens", f.bearer,
		map[string]any{"kind": "pat", "scopes": []string{"audit:read"}, "projectRef": f.project},
		map[string]string{"Idempotency-Key": rand.Text(), "Codename-Step-Up": strings.Repeat("A", 43)}, 422)
}

func (f *supplyFixture) checkHistoryAuditScope(t *testing.T) {
	t.Helper()
	const path = "/api/v1/operations?organizationRef="
	request := f.auditRequest(t, http.MethodGet, path+f.org.String(), f.bearer, nil, nil, 200)
	var one bool
	require(t, f.admin.QueryRow(f.ctx, `
SELECT count(*) = 1 AND bool_and(org_id=$1 AND action='listOperations' AND result='allowed' AND safe_fields='{}'::jsonb)
    AND NOT EXISTS (SELECT FROM codename.installation_audit WHERE request_id=$2)
FROM codename.audit_events WHERE request_id=$2`, f.org.String(), request).Scan(&one))
	if !one {
		t.Fatal("organization-scoped history did not write one organization audit row")
	}
	request = f.auditRequest(t, http.MethodGet, path+f.other.String(), f.bearer, nil, nil, 404)
	f.checkInstallationOnly(t, request, "listOperations")
}

func (f *supplyFixture) checkAIPolicyAudit(t *testing.T) {
	scope := model.ScopeRef{InstallationID: f.installation, OrganizationID: f.org}
	permissions := []string{"secrets:write-value"}
	bearer := f.issueSupplyCredential(t, identity.TokenSpec{Kind: identity.TokenAI, Scope: scope,
		Permissions: permissions, Toolsets: []string{"config"}, Risk: model.RiskSensitive},
		map[string]any{"kind": "ai", "risk": "sensitive", "toolsets": []string{"config"}, "scopes": permissions, "acceptSecretInput": true})
	path := f.orgPath + "/secret-refs/value/plan"
	input := server.ScopedSecretValuePlan{Purpose: "runtime", Value: new("request-audit-fixture")}
	for _, key := range []string{"AUDIT_ONE", "AUDIT_TWO", "AUDIT_THREE"} {
		input.Key = key
		f.auditRequest(t, http.MethodPost, path, bearer, input, map[string]string{"Idempotency-Key": rand.Text()}, 201)
	}
	input.Key = "AUDIT_FOUR"
	pathIDs := map[string]string{"orgId": f.org.String()}
	request := f.auditRequest(t, http.MethodPost, path, bearer, input, map[string]string{"Idempotency-Key": rand.Text()}, 429)
	f.checkAuditRow(t, request, "planSecretSet", errcode.AI003, pathIDs)

	f.exec(t, "UPDATE codename.organizations SET ai_write_disabled=true WHERE id=$1", f.org.String())
	request = f.auditRequest(t, http.MethodPost, path, bearer, input, map[string]string{"Idempotency-Key": rand.Text()}, 403)
	f.checkAuditRow(t, request, "planSecretSet", errcode.AI001, pathIDs)
}

func (f *supplyFixture) checkStandalonePlanDenial(t *testing.T) {
	subject, err := model.NewSubject(model.SubjectID(f.subject), model.SubjectHuman)
	require(t, err)
	scope, err := model.NewTenantScope(subject, work.ScopeOrganization, model.ScopeRef{
		InstallationID: f.installation, OrganizationID: f.org,
	})
	require(t, err)
	request := newFixtureID(t)
	require(t, f.backend.AppendDenied(f.ctx, ports.DeniedAudit{Scope: scope, AuditRecord: ports.AuditRecord{
		SubjectID: subject.ID(), RequestID: model.RequestID(request), Action: "applyChangePlan", Code: string(errcode.PLAN001),
	}}))
	var one bool
	require(t, f.admin.QueryRow(f.ctx, `
SELECT count(*) = 1 AND bool_and(org_id=$1 AND result='denied' AND subject_actor IS NULL)
    AND NOT EXISTS (SELECT FROM codename.installation_audit WHERE request_id=$2)
FROM codename.audit_events WHERE request_id=$2`, f.org.String(), request.String()).Scan(&one))
	if !one {
		t.Fatal("standalone plan denial did not write one organization audit row")
	}
}

func (f *supplyFixture) checkAuditRow(t *testing.T, request, action string, code errcode.Code, pathIDs map[string]string) {
	t.Helper()
	var one bool
	path, err := json.Marshal(pathIDs)
	require(t, err)
	require(t, f.admin.QueryRow(f.ctx, `
SELECT count(*) = 1 AND bool_and(org_id = $1 AND action = $3 AND result = 'denied' AND subject_actor IS NULL
    AND plan_id IS NULL AND operation_id IS NULL AND safe_fields = jsonb_build_object('code', $4::text, 'pathIds', $5::jsonb))
    AND NOT EXISTS (SELECT FROM codename.installation_audit WHERE request_id = $2)
FROM codename.audit_events WHERE request_id = $2`, f.org.String(), request, action, string(code), path).Scan(&one))
	if !one {
		t.Fatalf("request %s did not have exactly one redacted organization row", request)
	}
}

func (f *supplyFixture) checkInstallationOnly(t *testing.T, request, action string) {
	t.Helper()
	var one bool
	require(t, f.admin.QueryRow(f.ctx, `
SELECT count(*) = 1 AND bool_and(installation_id = $1 AND action = $3 AND decision = 'denied' AND safe_fields->>'code' = $4)
    AND NOT EXISTS (SELECT FROM codename.audit_events WHERE request_id = $2)
FROM codename.installation_audit WHERE request_id = $2`, f.installation.String(), request, action, string(errcode.RES001)).Scan(&one))
	if !one {
		t.Fatalf("request %s did not have exactly one installation row", request)
	}
}

func (f *supplyFixture) checkAuthenticationAudit(t *testing.T) {
	const path = "/api/v1/auth/session"
	for range 8 {
		f.auditRequest(t, http.MethodGet, path, "", nil, nil, 401)
	}
	var rows, attempts, sources int
	require(t, f.admin.QueryRow(f.ctx, `
SELECT count(*), sum((safe_fields->>'count')::int), min(jsonb_array_length(safe_fields->'sources'))
FROM codename.installation_audit WHERE installation_id=$1 AND action='authenticationFailure'
AND safe_fields->>'listener'='management' AND safe_fields->>'reason'='missing'`, f.installation.String()).Scan(&rows, &attempts, &sources))
	if rows != 1 || attempts != 8 || sources != 5 {
		t.Fatalf("missing credential summary rows=%d attempts=%d sources=%d", rows, attempts, sources)
	}
	f.exec(t, `UPDATE codename.installation_audit SET occurred_at = clock_timestamp() - interval '61 seconds'
WHERE installation_id=$1 AND safe_fields->>'reason'='missing'`, f.installation.String())
	newWindow := f.auditRequest(t, http.MethodGet, path, "", nil, nil, 401)
	require(t, f.admin.QueryRow(f.ctx, `SELECT (safe_fields->>'count')::int FROM codename.installation_audit WHERE request_id=$1`, newWindow).Scan(&attempts))
	if attempts != 1 {
		t.Fatalf("new minute summary count = %d", attempts)
	}

	scope := model.ScopeRef{InstallationID: f.installation, OrganizationID: f.org}
	bearer := f.issueSupplyCredential(t, identity.TokenSpec{Kind: identity.TokenPAT, Scope: scope, Permissions: []string{"audit:read"}},
		map[string]any{"kind": "pat", "scopes": []string{"audit:read"}})
	f.exec(t, `UPDATE codename.api_tokens SET revoked_at=now() WHERE org_id=$1 AND scope_names = ARRAY['audit:read']`, f.org.String())
	for range 3 {
		f.auditRequest(t, http.MethodGet, f.orgPath+"/audit", bearer, nil, nil, 401)
	}
	require(t, f.admin.QueryRow(f.ctx, `SELECT count(*), sum((safe_fields->>'count')::int) FROM codename.audit_events
WHERE org_id=$1 AND action='authenticationFailure'`, f.org.String()).Scan(&rows, &attempts))
	if rows != 1 || attempts != 3 {
		t.Fatalf("revoked credential summary rows=%d attempts=%d", rows, attempts)
	}
	f.exec(t, `UPDATE codename.audit_events SET occurred_at=clock_timestamp()-interval '10 minutes 1 second'
WHERE org_id=$1 AND action='authenticationFailure'`, f.org.String())
	newWindow = f.auditRequest(t, http.MethodGet, f.orgPath+"/audit", bearer, nil, nil, 401)
	require(t, f.admin.QueryRow(f.ctx, `SELECT (safe_fields->>'count')::int FROM codename.audit_events WHERE request_id=$1`, newWindow).Scan(&attempts))
	if attempts != 1 {
		t.Fatalf("new revoked credential window count = %d", attempts)
	}
	f.auditRequest(t, http.MethodPost, "/api/v1/auth/logout", f.bearer, map[string]string{}, nil, 204)
	for range 2 {
		f.auditRequest(t, http.MethodGet, path, f.bearer, nil, nil, 401)
	}
	require(t, f.admin.QueryRow(f.ctx, `SELECT count(*), sum((safe_fields->>'count')::int) FROM codename.installation_audit
WHERE installation_id=$1 AND action='authenticationFailure' AND safe_fields->>'reason'='revoked'`,
		f.installation.String()).Scan(&rows, &attempts))
	if rows != 1 || attempts != 2 {
		t.Fatalf("revoked session summary rows=%d attempts=%d", rows, attempts)
	}

	f.clock.now = f.clock.now.Add(31 * 24 * time.Hour)
	request := f.auditRequest(t, http.MethodGet, f.orgPath+"/audit", bearer, nil, nil, 401)
	var reason string
	require(t, f.admin.QueryRow(f.ctx, `SELECT safe_fields->>'reason' FROM codename.installation_audit WHERE request_id=$1`, request).Scan(&reason))
	if reason != "expired" {
		t.Fatalf("expired credential summary reason = %s", reason)
	}
}

func (f *supplyFixture) checkAuditRLS(t *testing.T, dsn string) {
	t.Helper()
	conn := connect(t, f.ctx, dsn)
	tx, err := conn.Begin(f.ctx)
	require(t, err)
	defer func() { _ = tx.Rollback(f.ctx) }()
	_, err = tx.Exec(f.ctx, "SET LOCAL ROLE codename_api")
	require(t, err)
	_, err = tx.Exec(f.ctx, "SELECT set_config('app.org_id', $1, true), set_config('app.installation_id', $2, true)", f.other.String(), f.installation.String())
	require(t, err)
	var count int
	require(t, tx.QueryRow(f.ctx, "SELECT count(*) FROM codename.audit_events WHERE org_id=$1", f.org.String()).Scan(&count))
	if count != 0 {
		t.Fatalf("unrelated organization saw %d audit rows", count)
	}
	var pgErr *pgconn.PgError
	err = tx.QueryRow(f.ctx, "SELECT count(*) FROM codename.installation_audit").Scan(&count)
	if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Fatalf("installation audit select returned %v, want insufficient privilege", err)
	}
}

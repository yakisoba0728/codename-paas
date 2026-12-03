//go:build integration

package postgres_test

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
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
	t.Run("LoginAttribution", f.checkLoginAttribution)
	t.Run("LoginParity", f.checkLoginParity)
	t.Run("LegacyToken", f.checkLegacyAuditToken)
	t.Run("InactiveCredentials", f.checkInactiveAuthenticationAudit)
	t.Run("401", f.checkAuthenticationAudit)
	t.Run("RLS", func(t *testing.T) {
		f.checkAuditRLS(t, dsns["api"])
		f.checkAuditMutationRights(t, dsns)
	})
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
	actor := tokenID(t, f, []string{"projects:read", "audit:read"})
	for _, target := range []work.ID{f.app, newFixtureID(t)} {
		path := f.envPath + "/applications/" + target.String()
		request := f.auditRequest(t, http.MethodGet, path, bearer, nil, nil, 404)
		f.checkAuditRow(t, request, "getApp", errcode.RES001, actor, map[string]string{
			"orgId": f.org.String(), "projectId": f.project.String(), "environmentId": f.environment.String(), "appId": target.String(),
		})
	}
	for _, org := range []work.ID{f.other, newFixtureID(t)} {
		request := f.auditRequest(t, http.MethodGet, "/api/v1/organizations/"+org.String(), f.bearer, nil, nil, 404)
		f.checkInstallationOnly(t, request, "getOrg", f.subject)
		request = f.auditRequest(t, http.MethodGet, "/api/v1/organizations/"+org.String(), bearer, nil, nil, 404)
		f.checkInstallationOnly(t, request, "getOrg", actor)
	}
	f.checkHistoryAuditScope(t)
	missingPlan := "/api/v1/change-plans/" + newFixtureID(t).String()
	f.checkInstallationOnly(t, f.auditRequest(t, http.MethodGet, missingPlan, f.bearer, nil, nil, 404), "getChangePlan", f.subject)

	f.checkMalformedAuditPath(t)

	input := server.BuildPoolPlan{Name: "audit-pool", Spec: server.BuildPoolSpec{
		Architecture: "amd64", MaxConcurrent: 2, ServerRefs: []server.UID{server.UID(f.builder)},
	}}
	var plan server.ChangePlan
	res := f.send(f.ctx, false, http.MethodPost, f.orgPath+"/build-pools/plan", f.bearer, input,
		map[string]string{"Idempotency-Key": rand.Text()})
	require(t, res.err)
	if res.status != 201 {
		t.Fatalf("plan creation returned %d: %s", res.status, res.body)
	}
	require(t, json.Unmarshal(res.body, &plan))
	var count int
	require(t, f.admin.QueryRow(f.ctx, "SELECT count(*) FROM codename.audit_events WHERE org_id=$1 AND request_id=$2",
		f.org.String(), res.headers.Get("X-Request-Id")).Scan(&count))
	if count != 1 {
		t.Fatalf("plan creation recorded %d audit events", count)
	}
	planID := work.ID(plan.Metadata.Uid).String()
	request := f.auditRequest(t, http.MethodGet, "/api/v1/change-plans/"+planID, bearer, nil, nil, 404)
	f.checkAuditRow(t, request, "getChangePlan", errcode.RES001, actor, map[string]string{"planId": planID})
	request = f.auditRequest(t, http.MethodPost, "/api/v1/change-plans/"+planID+"/apply", f.bearer, map[string]string{},
		map[string]string{"If-Match": `"sha256:` + strings.Repeat("1", 64) + `"`, "Idempotency-Key": rand.Text()}, 412)
	f.checkAuditRow(t, request, "applyChangePlan", errcode.PLAN001, f.subject, map[string]string{"planId": planID})
	var page server.AuditEntryPage
	f.call(t, false, http.MethodGet, f.orgPath+"/audit?action=applyChangePlan", bearer, nil, 200, &page)
	if len(page.Items) != 1 || page.Items[0].Code == nil || *page.Items[0].Code != string(errcode.PLAN001) ||
		page.Items[0].ActorRef == nil || work.ID(*page.Items[0].ActorRef) != f.subject {
		t.Fatalf("organization audit did not expose the response decision: %+v", page.Items)
	}

	f.checkImplicitOperationAudit(t, plan)

	f.auditRequest(t, http.MethodPost, f.orgPath+"/tokens", f.bearer,
		map[string]any{"kind": "pat", "scopes": []string{"audit:read"}, "projectRef": f.project},
		map[string]string{"Idempotency-Key": rand.Text(), "Codename-Step-Up": strings.Repeat("A", 43)}, 422)
}

func (f *supplyFixture) checkMalformedAuditPath(t *testing.T) {
	t.Helper()
	request := f.auditRequest(t, http.MethodGet, "/api/v1/organizations/invalid", f.bearer, nil, nil, 400)
	var fields string
	require(t, f.admin.QueryRow(f.ctx, `
SELECT safe_fields::text FROM codename.installation_audit
WHERE request_id=$1 AND action='getOrg' AND decision='denied'
  AND safe_fields=jsonb_build_object('code',$2::text,'subjectRef',$3::text)`,
		request, string(errcode.REQ001), f.subject.String()).Scan(&fields))
}

func (f *supplyFixture) checkImplicitOperationAudit(t *testing.T, plan server.ChangePlan) {
	t.Helper()
	operation := f.apply(t, plan, map[string]string{}, "")
	scope := model.ScopeRef{InstallationID: f.installation, OrganizationID: f.org, ProjectID: f.project}
	bearer := f.issueSupplyCredential(t, identity.TokenSpec{Kind: identity.TokenPAT, Scope: scope, Permissions: []string{"operations:read"}},
		map[string]any{"kind": "pat", "scopes": []string{"operations:read"}, "projectRef": f.project})
	path := "/api/v1/operations/"
	id := operation.Metadata.Uid.String()
	request := f.auditRequest(t, http.MethodGet, path+id, bearer, nil, nil, 404)
	f.checkAuditRow(t, request, "getOperation", errcode.RES001, tokenID(t, f, []string{"operations:read"}), map[string]string{"operationId": id})
	missing := path + newFixtureID(t).String()
	request = f.auditRequest(t, http.MethodGet, missing, bearer, nil, nil, 404)
	f.checkInstallationOnly(t, request, "getOperation", tokenID(t, f, []string{"operations:read"}))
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
	f.checkInstallationOnly(t, request, "listOperations", f.subject)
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
	f.checkAuditRow(t, request, "planSecretSet", errcode.AI003, tokenID(t, f, permissions), pathIDs)

	f.exec(t, "UPDATE codename.organizations SET ai_write_disabled=true WHERE id=$1", f.org.String())
	request = f.auditRequest(t, http.MethodPost, path, bearer, input, map[string]string{"Idempotency-Key": rand.Text()}, 403)
	f.checkAuditRow(t, request, "planSecretSet", errcode.AI001, tokenID(t, f, permissions), pathIDs)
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
SELECT count(*) = 1 AND bool_and(org_id=$1 AND result='denied' AND subject_actor=$3)
    AND NOT EXISTS (SELECT FROM codename.installation_audit WHERE request_id=$2)
FROM codename.audit_events WHERE request_id=$2`, f.org.String(), request.String(), f.subject.String()).Scan(&one))
	if !one {
		t.Fatal("standalone plan denial did not write one organization audit row")
	}
}

func (f *supplyFixture) checkAuditRow(t *testing.T, request, action string, code errcode.Code, subject work.ID, pathIDs map[string]string) {
	t.Helper()
	var one bool
	path, err := json.Marshal(pathIDs)
	require(t, err)
	require(t, f.admin.QueryRow(f.ctx, `
SELECT count(*) = 1 AND bool_and(org_id = $1 AND action = $3 AND result = 'denied' AND subject_actor = $6
    AND plan_id IS NULL AND operation_id IS NULL AND safe_fields = jsonb_build_object('code', $4::text, 'pathIds', $5::jsonb))
    AND NOT EXISTS (SELECT FROM codename.installation_audit WHERE request_id = $2)
FROM codename.audit_events WHERE request_id = $2`, f.org.String(), request, action, string(code), path, subject.String()).Scan(&one))
	if !one {
		t.Fatalf("request %s did not have exactly one scoped organization row with the expected actor", request)
	}
}

func (f *supplyFixture) checkInstallationOnly(t *testing.T, request, action string, subject work.ID) {
	t.Helper()
	var one bool
	require(t, f.admin.QueryRow(f.ctx, `
SELECT count(*) = 1 AND bool_and(installation_id = $1 AND action = $3 AND decision = 'denied' AND safe_fields->>'code' = $4 AND safe_fields->>'subjectRef' = $5)
    AND NOT EXISTS (SELECT FROM codename.audit_events WHERE request_id = $2)
FROM codename.installation_audit WHERE request_id = $2`, f.installation.String(), request, action, string(errcode.RES001), subject.String()).Scan(&one))
	if !one {
		t.Fatalf("request %s did not have exactly one installation row", request)
	}
}

func tokenID(t *testing.T, f *supplyFixture, scopes []string) work.ID {
	t.Helper()
	var token string
	require(t, f.admin.QueryRow(f.ctx, "SELECT id::text FROM codename.api_tokens WHERE org_id=$1 AND scope_names @> $2 AND scope_names <@ $2",
		f.org.String(), scopes).Scan(&token))
	id, err := work.ParseID(token)
	require(t, err)
	return id
}

func (f *supplyFixture) checkLoginAttribution(t *testing.T) {
	t.Helper()
	failed := map[string]string{"account": apiAccount, "password": rand.Text()}
	request := f.auditRequest(t, http.MethodPost, "/api/v1/auth/login", "", failed, nil, 401)
	f.checkIdentityDenial(t, request, "startLogin")
	request = f.auditRequest(t, http.MethodPost, "/api/v1/auth/reauth", f.bearer,
		map[string]string{"password": rand.Text(), "totp": f.code(f.step + 1)}, nil, 401)
	f.checkIdentityDenial(t, request, "reauthenticate")

	f.exec(t, `ALTER TABLE codename.installation_audit ADD CONSTRAINT test_login_audit_failure
CHECK (action <> 'startLogin') NOT VALID`)
	defer f.exec(t, "ALTER TABLE codename.installation_audit DROP CONSTRAINT test_login_audit_failure")
	f.auditRequest(t, http.MethodPost, "/api/v1/auth/login", "", failed, nil, http.StatusServiceUnavailable)
}

func (f *supplyFixture) checkLoginParity(t *testing.T) {
	t.Helper()
	start := f.clock.now
	defer func() { f.clock.now = start }()
	accounts := [...]string{apiAccount, "missing-audit@example.test"}
	var samples [len(accounts)][]time.Duration
	for round := range 9 {
		f.clock.now = f.clock.now.Add(61 * time.Second)
		for offset := range accounts {
			index := (round + offset) % len(accounts)
			begin := time.Now()
			id := f.auditRequest(t, http.MethodPost, "/api/v1/auth/login", "",
				map[string]string{"account": accounts[index], "password": rand.Text()}, nil, http.StatusUnauthorized)
			samples[index] = append(samples[index], time.Since(begin))
			var one bool
			require(t, f.admin.QueryRow(f.ctx, `
SELECT count(*)=1 AND bool_and(action='startLogin' AND decision='denied' AND safe_fields->>'code'=$2)
FROM codename.installation_audit WHERE request_id=$1`, id, string(errcode.AUTH001)).Scan(&one))
			if !one {
				t.Fatalf("login denial did not use the request audit path for account case %d", index)
			}
		}
	}
	for _, series := range samples {
		slices.Sort(series)
	}
	known, missing := samples[0][len(samples[0])/2], samples[1][len(samples[1])/2]
	t.Logf("login denial p50 with known account %s and missing account %s", known, missing)
	if max(known, missing)-min(known, missing) > max(75*time.Millisecond, min(known, missing)/3) {
		t.Fatal("login denial latencies diverged")
	}
}

func (f *supplyFixture) checkIdentityDenial(t *testing.T, request, action string) {
	t.Helper()
	var one bool
	require(t, f.admin.QueryRow(f.ctx, `
SELECT count(*) = 1 AND coalesce(bool_and(action=$2 AND decision='denied' AND
    safe_fields=jsonb_build_object('code',$3::text,'subjectRef',$4::text)), false)
FROM codename.installation_audit WHERE request_id=$1`,
		request, action, string(errcode.AUTH001), f.subject.String()).Scan(&one))
	if !one {
		t.Fatalf("%s did not record the subject on authentication failure", action)
	}
}

func (f *supplyFixture) checkLegacyAuditToken(t *testing.T) {
	scope := model.ScopeRef{InstallationID: f.installation, OrganizationID: f.org, ProjectID: f.project}
	bearer := f.issueSupplyCredential(t, identity.TokenSpec{Kind: identity.TokenPAT, Scope: scope, Permissions: []string{"projects:read"}},
		map[string]any{"kind": "pat", "scopes": []string{"projects:read"}, "projectRef": f.project})
	var actor work.ID
	require(t, f.admin.QueryRow(f.ctx, `
UPDATE codename.api_tokens SET scope_names = ARRAY['projects:read', 'audit:read']
WHERE org_id=$1 AND project_id=$2 AND scope_names=ARRAY['projects:read']
RETURNING id::text`, f.org.String(), f.project.String()).Scan((*stringID)(&actor)))
	request := f.auditRequest(t, http.MethodGet, f.orgPath+"/audit", bearer, nil, nil, 404)
	f.checkAuditRow(t, request, "listAudit", errcode.RES001, actor, map[string]string{"orgId": f.org.String()})
}

func (f *supplyFixture) checkInactiveAuthenticationAudit(t *testing.T) {
	t.Helper()
	f.clock.now = f.clock.now.Add(12 * time.Minute)
	issued := f.loginSession(t)
	f.clock.now = f.clock.now.Add(30 * time.Second)
	second := f.loginSession(t)

	f.exec(t, "UPDATE codename.users SET disabled_at=now() WHERE id=$1", f.subject.String())
	defer f.exec(t, "UPDATE codename.users SET disabled_at=NULL WHERE id=$1", f.subject.String())
	const path = "/api/v1/auth/session"
	request := f.auditRequest(t, http.MethodGet, path, issued.SessionToken, nil, nil, 401)
	var subject string
	require(t, f.admin.QueryRow(f.ctx, `
SELECT safe_fields->>'subjectRef' FROM codename.installation_audit
WHERE request_id=$1 AND action='authenticationFailure' AND safe_fields->>'reason'='inactive' AND safe_fields->>'count'='1'`,
		request).Scan(&subject))
	if subject != f.subject.String() {
		t.Fatal("inactive credential did not record its user")
	}

	f.exec(t, `ALTER TABLE codename.installation_audit ADD CONSTRAINT test_inactive_audit_failure
CHECK (action <> 'authenticationFailure') NOT VALID`)
	defer f.exec(t, "ALTER TABLE codename.installation_audit DROP CONSTRAINT test_inactive_audit_failure")
	f.auditRequest(t, http.MethodGet, path, second.SessionToken, nil, nil, 401)
}

// loginSession opens another administrator session at the fixture clock, which must be on an unused TOTP step.
func (f *supplyFixture) loginSession(t *testing.T) server.SessionIssued {
	t.Helper()
	var challenge server.MFAChallenge
	f.call(t, false, http.MethodPost, "/api/v1/auth/login", "",
		map[string]string{"account": apiAccount, "password": f.password}, 200, &challenge)
	f.step = f.clock.now.Unix() / 30
	var issued server.SessionIssued
	f.call(t, false, http.MethodPost, "/api/v1/auth/login/verify", "",
		map[string]string{"challengeToken": challenge.ChallengeToken, "totp": f.code(f.step)}, 200, &issued)
	return issued
}

func (f *supplyFixture) checkAuthenticationAudit(t *testing.T) {
	const path = "/api/v1/auth/session"
	var requests sync.WaitGroup
	results := make(chan apiResult, 8)
	for range cap(results) {
		requests.Go(func() { results <- f.send(f.ctx, false, http.MethodGet, path, "", nil, nil) })
	}
	requests.Wait()
	for range cap(results) {
		res := <-results
		require(t, res.err)
		if res.status != 401 {
			t.Fatalf("anonymous request returned %d: %s", res.status, res.body)
		}
	}

	scope := model.ScopeRef{InstallationID: f.installation, OrganizationID: f.org}
	issue := func(permission string) (string, work.ID) {
		t.Helper()
		scopes := []string{permission}
		bearer := f.issueSupplyCredential(t, identity.TokenSpec{Kind: identity.TokenPAT, Scope: scope, Permissions: scopes},
			map[string]any{"kind": "pat", "scopes": scopes})
		return bearer, tokenID(t, f, scopes)
	}
	revoke := func(token work.ID) {
		t.Helper()
		f.exec(t, "UPDATE codename.api_tokens SET revoked_at=now() WHERE org_id=$1 AND id=$2", f.org.String(), token.String())
	}
	bearer, revoked := issue("audit:read")
	issuerLost, memberToken := issue("inventory:read")
	revoke(revoked)
	t.Run("RevokedBeforeDrain", func(t *testing.T) {
		request := f.auditRequest(t, http.MethodGet, f.orgPath+"/audit", bearer, nil, nil, 401)
		f.checkRevokedTokenFirst(t, request, revoked)
	})
	for range 2 {
		f.auditRequest(t, http.MethodGet, f.orgPath+"/audit", bearer, nil, nil, 401)
	}
	f.exec(t, "UPDATE codename.memberships SET revoked_at=now() WHERE org_id=$1 AND user_id=$2", f.org.String(), f.subject.String())
	issuerRequest := f.auditRequest(t, http.MethodGet, f.orgPath+"/audit", issuerLost, nil, nil, 401)
	f.checkRevokedTokenFirst(t, issuerRequest, memberToken)
	f.exec(t, "UPDATE codename.memberships SET revoked_at=NULL WHERE org_id=$1 AND user_id=$2", f.org.String(), f.subject.String())

	lateBearer, late := issue("organizations:read")
	revoke(late)
	unrevokedBearer, unrevoked := issue("environments:read")
	f.clock.now = f.clock.now.Add(30 * time.Second)
	idle := f.loginSession(t)
	var idleSession string
	require(t, f.admin.QueryRow(f.ctx, "SELECT id::text FROM codename.human_sessions WHERE user_id=$1 ORDER BY authenticated_at DESC LIMIT 1",
		f.subject.String()).Scan(&idleSession))
	f.auditRequest(t, http.MethodPost, "/api/v1/auth/logout", idle.SessionToken, map[string]string{}, nil, 204)

	f.auditRequest(t, http.MethodPost, "/api/v1/auth/logout", f.bearer, map[string]string{}, nil, 204)
	session := f.revokedSessionFirst(t, f.auditRequest(t, http.MethodGet, path, f.bearer, nil, nil, 401))
	f.auditRequest(t, http.MethodGet, path, f.bearer, nil, nil, 401)
	f.clock.now = f.clock.now.Add(31 * time.Minute)
	t.Run("RevokedIdleSessionBeforeDrain", func(t *testing.T) {
		if got := f.revokedSessionFirst(t, f.auditRequest(t, http.MethodGet, path, idle.SessionToken, nil, nil, 401)); got != idleSession {
			t.Fatalf("idle revoked session recorded credential %s, want %s", got, idleSession)
		}
	})
	f.clock.now = f.clock.now.Add(31 * 24 * time.Hour)
	t.Run("RevokedExpiredTokenBeforeDrain", func(t *testing.T) {
		f.checkRevokedTokenFirst(t, f.auditRequest(t, http.MethodGet, f.orgPath+"/audit", lateBearer, nil, nil, 401), late)
	})
	f.auditRequest(t, http.MethodGet, path, idle.SessionToken, nil, nil, 401)
	f.auditRequest(t, http.MethodGet, f.orgPath+"/audit", bearer, nil, nil, 401)
	f.auditRequest(t, http.MethodGet, f.orgPath+"/audit", unrevokedBearer, nil, nil, 401)
	require(t, f.stopAPI())

	f.checkInstallationSummary(t, "missing", 8, `["127.0.0.1"]`)
	for credential, rows := range map[string]int{session: 2, idleSession: 2} {
		var got int
		require(t, f.admin.QueryRow(f.ctx, `
SELECT count(*) FROM codename.installation_audit
WHERE installation_id=$1 AND action='authenticationFailure' AND safe_fields->>'reason'='revoked'
AND safe_fields->>'subjectRef'=$2 AND safe_fields->>'credentialRef'=$3 AND (safe_fields->>'count')::int=1`,
			f.installation.String(), f.subject.String(), credential).Scan(&got))
		if got != rows {
			t.Fatalf("revoked session %s first event and summary rows: %d, want %d", credential, got, rows)
		}
	}
	f.checkInstallationSummary(t, "expired", 1, `["127.0.0.1"]`)
	for token, want := range map[work.ID][2]int{revoked: {2, 4}, late: {1, 1}, unrevoked: {0, 0}} {
		var rows, uses int
		var attributed bool
		require(t, f.admin.QueryRow(f.ctx, `
SELECT count(*), coalesce(sum((safe_fields->>'count')::int), 0), coalesce(bool_and(subject_actor IS NOT DISTINCT FROM ($2::text)::uuid), true)
FROM codename.audit_events WHERE org_id=$1 AND action='authenticationFailure' AND safe_fields->>'credentialRef'=$2::text`,
			f.org.String(), token.String()).Scan(&rows, &uses, &attributed))
		if rows != want[0] || uses != want[1] || !attributed {
			t.Fatalf("token %s recorded %d attributed(%t) rows for %d uses, want %d rows for %d uses", token, rows, attributed, uses, want[0], want[1])
		}
	}
}

// revokedSessionFirst returns the session named by the first-event row that a revoked session left for its request.
func (f *supplyFixture) revokedSessionFirst(t *testing.T, request string) string {
	t.Helper()
	var subject, credential string
	require(t, f.admin.QueryRow(f.ctx, `
SELECT safe_fields->>'subjectRef', safe_fields->>'credentialRef' FROM codename.installation_audit
WHERE request_id=$1 AND action='authenticationFailure' AND safe_fields->>'reason'='revoked' AND (safe_fields->>'count')::int=1`,
		request).Scan(&subject, &credential))
	if subject != f.subject.String() {
		t.Fatal("revoked session audit did not identify the user")
	}
	return credential
}

func (f *supplyFixture) checkRevokedTokenFirst(t *testing.T, request string, token work.ID) {
	t.Helper()
	var actor work.ID
	require(t, f.admin.QueryRow(f.ctx, `
SELECT subject_actor::text FROM codename.audit_events
WHERE org_id=$1 AND request_id=$2 AND action='authenticationFailure' AND result='denied'
  AND safe_fields->>'credentialRef'=$3 AND (safe_fields->>'count')::int=1`,
		f.org.String(), request, token.String()).Scan((*stringID)(&actor)))
	if actor != token {
		t.Fatal("revoked credential first event did not identify the token")
	}
}

func (f *supplyFixture) checkInstallationSummary(t *testing.T, reason string, count int, sources string) {
	t.Helper()
	var one bool
	require(t, f.admin.QueryRow(f.ctx, `
SELECT count(*)=1 AND coalesce(bool_and((safe_fields->>'count')::int=$3 AND
    safe_fields->'sources'=$4::jsonb), false)
FROM codename.installation_audit WHERE installation_id=$1 AND action='authenticationFailure' AND safe_fields->>'reason'=$2`,
		f.installation.String(), reason, count, sources).Scan(&one))
	if !one {
		t.Fatalf("expected one %s summary with count %d and sources %s", reason, count, sources)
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

func (f *supplyFixture) checkAuditMutationRights(t *testing.T, dsns map[string]string) {
	t.Helper()
	for _, role := range []string{"api", "migrator"} {
		conn := connect(t, f.ctx, dsns[role])
		for _, table := range []string{"audit_events", "installation_audit"} {
			for _, statement := range []string{
				"UPDATE codename." + table + " SET action = 'mutated'",
				"DELETE FROM codename." + table,
			} {
				tx, err := conn.Begin(f.ctx)
				require(t, err)
				_, err = tx.Exec(f.ctx, "SET LOCAL ROLE codename_"+role)
				require(t, err)
				_, err = tx.Exec(f.ctx, "SELECT set_config('app.org_id', $1, true), set_config('app.installation_id', $2, true)",
					f.org.String(), f.installation.String())
				require(t, err)
				tag, err := tx.Exec(f.ctx, statement)
				require(t, tx.Rollback(f.ctx))
				var pgErr *pgconn.PgError
				if (err != nil && (!errors.As(err, &pgErr) || pgErr.Code != "42501")) || tag.RowsAffected() != 0 {
					t.Errorf("%s ran %q: %s, %v", role, statement, tag, err)
				}
			}
		}
	}
}

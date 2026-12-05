//go:build integration

package docker_test

import (
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/work"
)

func TestProductDockerHeldAuthorityResolutionMatrix(t *testing.T) {
	for _, test := range []struct{ reason, resolve string }{
		{"ai-disabled", "retry"}, {"principal-revoked", "retry"}, {"principal-revoked", "skip"}, {"policy-changed", "skip"},
	} {
		t.Run(test.reason+"-"+test.resolve, func(t *testing.T) {
			testProductDockerHeldAuthorityResolution(t, test.reason, test.resolve)
		})
	}
}

func testProductDockerHeldAuthorityResolution(t *testing.T, reason, resolution string) {
	t.Helper()
	f, _, _, first, second := startR4DockerFixture(t, false, false)
	api, intake, artifactKey := f.startR4REST(first, second)
	product := f.heldMatrixProductSession()
	var otherApp server.Application
	var otherRevision work.ID
	if resolution != "retry" {
		otherApp = api.declareApplication("held-matrix-other", 0)
		operation, revision := api.deploy(otherApp, intake, artifactKey, first)
		f.waitR4Rollout(operation.Metadata.Uid.String())
		otherRevision = revision
	}
	app := api.declareApplication(reason+"-"+resolution, 12)
	initial, healthy := api.deploy(app, intake, artifactKey, first)
	f.waitR4Rollout(initial.Metadata.Uid.String())
	appPath := r4RESTEnv + "/applications/" + app.Metadata.Uid.String()
	api.call(http.MethodGet, appPath, nil, "", 200, &app)
	pending, _ := api.deploy(app, intake, artifactKey, second)
	operation := pending.Metadata.Uid.String()
	f.waitWithin(35*time.Second, "Prepare commits before changing deployment authority", func() bool {
		var prepared bool
		f.query(`SELECT EXISTS (SELECT FROM operation_steps WHERE operation_id=$1 AND step_no=0 AND completed_at IS NOT NULL)`, &prepared, operation)
		return prepared
	})
	restore := f.changeHeldAuthority(operation, reason)
	f.waitWithin(30*time.Second, "the worker holds the operation at the next effect", func() bool {
		var matched bool
		f.query(`SELECT phase='Held' AND reason=$2 FROM operations WHERE id=$1`, &matched, operation, reason)
		return matched
	})
	checkHeldChoice(product, operation, "retry", 422, "E-REQ-006")
	skip := checkHeldChoice(product, operation, "skip", 201, "")
	checkHeldChoice(product, operation, "rollback", 201, "")
	if resolution == "retry" {
		restore()
		assertStillHeld(t, f, operation)
		child := applyAuthorityResolution(t, product, checkHeldChoice(product, operation, "retry", 201, ""), operation, "")
		f.waitR4Rollout(child)
		f.waitR4Rollout(operation)
	} else {
		approval := approveHeldStop(t, f.restApprover(2), skip, app)
		f.blockHeldStopProjection()
		applyAuthorityResolution(t, product, skip, operation, approval)
		checkHeldChoice(product, operation, "skip", 409, "E-PLAN-005")
		assertHeldMatrixAppBlocked(t, product, &app, healthy)
		other := applyHeldMatrixRevision(api, &otherApp, otherRevision)
		if reason != "policy-changed" {
			f.waitR4Rollout(other)
		}
		f.sql(`DROP TRIGGER held_fixture_block_stop_projection ON operations`)
		f.waitWithin(40*time.Second, "the applied stop finishes the app's previous deployment", func() bool {
			var stopped bool
			f.query(`SELECT phase='PartiallyApplied' AND finished_at IS NOT NULL FROM operations WHERE id=$1`, &stopped, operation)
			return stopped
		})
	}
	following := applyHeldMatrixRevision(api, &app, healthy)
	if reason != "policy-changed" {
		f.waitR4Rollout(following)
	}
}

func assertHeldMatrixAppBlocked(t *testing.T, api r4REST, app *server.Application, revision work.ID) {
	t.Helper()
	path := r4RESTEnv + "/applications/" + app.Metadata.Uid.String()
	api.call(http.MethodGet, path, nil, "", 200, app)
	plan := api.plan(path+"/releases/plan", r2Config{
		"baseGeneration": app.Metadata.Generation, "revisionRef": revision.String(),
	})
	var denied server.Problem
	api.call(http.MethodPost, s3ApplyPath(plan), r2Config{}, strconv.Quote(plan.Status.Digest), 409, &denied)
	if denied.Code != "E-RES-002" {
		t.Fatalf("the in-flight resolution blocked the same app with %s", denied.Code)
	}
}

func (f *r2Fixture) heldMatrixProductSession() r4REST {
	f.t.Helper()
	installation := r2ID(r2Installation)
	macKey := r4IdentityDigest(f.identityKey[:], "codename/identity/mac/v1", installation[:])
	defer clear(macKey)
	var raw [32]byte
	rand.Read(raw[:])
	defer clear(raw[:])
	f.sql(`INSERT INTO human_sessions(id,user_id,session_mac,credential_generation,trust_generation,authenticated_at,recent_mfa_at,last_seen_at,expires_at)
SELECT gen_random_uuid(),user_id,$1,credential_generation,trust_generation,authenticated_at,recent_mfa_at,last_seen_at,expires_at
FROM human_sessions WHERE id='00000000-0000-4000-8000-0000000000df'`,
		r4IdentityDigest(macKey, "codename/identity/v1/cdn_session_", raw[:]))
	client := &http.Client{Timeout: 5 * time.Second}
	f.t.Cleanup(client.CloseIdleConnections)
	return r4REST{f: f, address: "http://" + f.api, bearer: "cdn_session_" + base64.RawURLEncoding.EncodeToString(raw[:]), client: client}
}

func (f *r2Fixture) changeHeldAuthority(operation, reason string) func() {
	f.t.Helper()
	switch reason {
	case "ai-disabled":
		token := must((id.Random{}).New())
		f.sql(`WITH accepted AS (SELECT * FROM operations WHERE id=$1),
registered AS (
    INSERT INTO api_tokens(org_id,id,issued_by,kind,scope_names,max_risk,toolsets,credential_generation,trust_generation,expires_at,revoked_at)
    SELECT o.org_id,$2,o.actor_id,'ai',ARRAY['releases:write'],'change',ARRAY['deploy'],u.credential_generation,o.trust_generation,now()+interval '1 hour',now()
    FROM accepted o JOIN users u ON u.id=o.actor_id RETURNING id
), changed AS (
    UPDATE change_plans p SET actor_kind='ai',actor_id=$2 FROM accepted o,registered
    WHERE (p.org_id,p.id)=(o.org_id,o.plan_id)
), authorized AS (
    UPDATE operation_authorizations a SET principal_session_id=NULL,principal_token_id=registered.id FROM registered WHERE a.operation_id=$1
), disabled AS (
    UPDATE organizations SET ai_write_disabled=true WHERE id=(SELECT org_id FROM accepted)
)
UPDATE operations SET actor_id=$2,authority_ref=$2 WHERE id=$1`, operation, token)
		return func() {
			f.sql(`UPDATE organizations SET ai_write_disabled=false WHERE id=$1`, r2Org)
			f.sql(`UPDATE api_tokens SET revoked_at=NULL WHERE id=$1`, token)
		}
	case "principal-revoked":
		session := must((id.Random{}).New())
		f.sql(`WITH replacement AS (
    INSERT INTO human_sessions(id,user_id,session_mac,credential_generation,trust_generation,authenticated_at,recent_mfa_at,last_seen_at,expires_at,revoked_at)
    SELECT $2,s.user_id,sha256(uuid_send($2)),s.credential_generation,s.trust_generation,s.authenticated_at,s.recent_mfa_at,s.last_seen_at,s.expires_at,now()
    FROM operations o JOIN human_sessions s ON s.id=o.authority_ref WHERE o.id=$1 RETURNING id
), authorized AS (
    UPDATE operation_authorizations a SET principal_session_id=replacement.id FROM replacement WHERE a.operation_id=$1
)
UPDATE operations SET authority_ref=replacement.id FROM replacement WHERE operations.id=$1`, operation, session)
		return func() { f.sql(`UPDATE human_sessions SET revoked_at=NULL WHERE id=$1`, session) }
	case "policy-changed":
		f.sql(`UPDATE organizations SET policy_generation=policy_generation+1 WHERE id=(SELECT org_id FROM operations WHERE id=$1)`, operation)
	}
	return func() {}
}

func checkHeldChoice(api r4REST, operation, choice string, status int, code string) server.ChangePlan {
	api.f.t.Helper()
	path := "/api/v1/operations/" + operation + "/resolve-held/plan"
	input := r2Config{"baseGeneration": 1, "resolution": choice, "reason": "review the held deployment"}
	if status == http.StatusCreated {
		return api.plan(path, input)
	}
	var denied server.Problem
	api.call(http.MethodPost, path, input, "", status, &denied)
	if string(denied.Code) != code {
		api.f.t.Fatalf("%s returned %s, want %s", choice, denied.Code, code)
	}
	return server.ChangePlan{}
}

func assertStillHeld(t *testing.T, f *r2Fixture, operation string) {
	t.Helper()
	var held bool
	f.query(`SELECT phase='Held' FROM operations WHERE id=$1`, &held, operation)
	if !held {
		t.Fatal("changing the original authority automatically resumed the operation")
	}
}

func applyAuthorityResolution(t *testing.T, api r4REST, plan server.ChangePlan, operation, approval string) string {
	t.Helper()
	key := api.f.seedS3TOTP()
	defer clear(key)
	headers := api.heldApplyHeaders(plan, operation, approval, func() string { return r2TOTP(key, time.Now().Unix()/r2TOTPPeriod) })
	input := r2Config{}
	if approval != "" {
		input["approvalRef"] = approval
	}
	var child server.Operation
	api.callWithHeaders(http.MethodPost, s3ApplyPath(plan), input, strconv.Quote(plan.Status.Digest), 202, &child, headers)
	return child.Metadata.Uid.String()
}

func applyHeldMatrixRevision(api r4REST, app *server.Application, revision work.ID) string {
	api.f.t.Helper()
	path := r4RESTEnv + "/applications/" + app.Metadata.Uid.String()
	api.call(http.MethodGet, path, nil, "", 200, app)
	operation := api.apply(api.plan(path+"/releases/plan", r2Config{
		"baseGeneration": app.Metadata.Generation, "revisionRef": revision.String(),
	}))
	return operation.Metadata.Uid.String()
}

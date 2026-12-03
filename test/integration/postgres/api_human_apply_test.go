//go:build integration

package postgres_test

import (
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/requestproof"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

func (f *apiFixture) applyHumanPlan(t *testing.T, admin *pgx.Conn, scope model.ScopeRef, token string, plan server.ChangePlan,
	prove func(*testing.T, ports.ActionIntent) string) server.Operation {
	t.Helper()
	if plan.Status == nil || plan.Status.Phase != server.ChangePlanStatusPhaseReady || len(plan.Status.RequiredApprovals) != 0 {
		t.Fatalf("human plan was not ready for step-up: %+v", plan.Status)
	}
	digest, err := requestproof.ApplyDigest(plan.Status.Digest, "")
	require(t, err)
	intent := ports.ActionIntent{Action: "applyChangePlan", Digest: digest, Resource: ports.ScopedResource{
		Scope: scope, Resource: work.ResourceRef{ID: work.ID(plan.Spec.SubjectRef.Uid)},
	}}
	path := "/api/v1/change-plans/" + plan.Metadata.Uid.String() + "/apply"
	input := server.ApplyInput{}
	wantDenial := func(headers map[string]string, code string) {
		t.Helper()
		var denied server.Problem
		f.callHeaders(t, false, "POST", path, token, input, headers, 403, &denied)
		if denied.Code != code {
			t.Fatalf("apply denial %s, want %s", denied.Code, code)
		}
	}
	wantDenial(applyTag(plan), "E-AUTH-003")
	wrong := intent
	wrong.Digest[0] ^= 1
	headers := applyTag(plan)
	headers["Codename-Step-Up"] = prove(t, wrong)
	wantDenial(headers, "E-AUTH-003")
	headers = applyTag(plan)
	headers["Codename-Confirmation"] = strings.Repeat("A", 43)
	wantDenial(headers, "E-APPROVAL-002")

	var before int
	require(t, admin.QueryRow(f.ctx, `SELECT count(*) FROM codename.mfa_consumptions m
JOIN codename.step_up_challenges c ON c.id=m.challenge_id
JOIN codename.human_sessions s ON s.id=c.session_id
WHERE s.user_id=$1 AND c.operation_id='applyChangePlan'`, f.subject).Scan(&before))
	headers = applyTag(plan)
	headers["Codename-Step-Up"] = prove(t, intent)
	badMatch := applyTag(plan)
	badMatch["If-Match"] = `"sha256:` + strings.Repeat("a", 64) + `"`
	badMatch["Codename-Step-Up"] = headers["Codename-Step-Up"]
	f.callHeaders(t, false, "POST", path, token, input, badMatch, 412, nil)
	var applied, replay server.Operation
	f.callHeaders(t, false, "POST", path, token, input, headers, 202, &applied)
	f.callHeaders(t, false, "POST", path, token, input, headers, 202, &replay)
	if replay.Metadata.Uid != applied.Metadata.Uid {
		t.Fatal("step-up apply replay created another operation")
	}
	headers["Idempotency-Key"] = newPlanKey()["Idempotency-Key"]
	f.callHeaders(t, false, "POST", path, token, input, headers, 409, nil)
	var consumed, approvals int
	require(t, admin.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM codename.mfa_consumptions m
JOIN codename.step_up_challenges c ON c.id=m.challenge_id
JOIN codename.human_sessions s ON s.id=c.session_id
WHERE s.user_id=$1 AND c.operation_id='applyChangePlan'),
(SELECT count(*) FROM codename.approvals WHERE org_id=$2 AND plan_id=$3)`, f.subject, f.org, plan.Metadata.Uid).Scan(&consumed, &approvals))
	if consumed != before+1 || approvals != 0 {
		t.Fatalf("human apply consumed %d proofs and left %d approval rows", consumed-before, approvals)
	}
	return applied
}

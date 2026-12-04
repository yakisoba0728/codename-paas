//go:build integration

package postgres_test

import (
	"context"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

func (h *hierarchyFixture) heldReasons(t *testing.T) {
	parent := h.seedAppHold(t, "policy-changed", h.session.ID)
	h.heldRefusal(t, parent, "retry", 422, "E-REQ-006", "현재 정책")
	h.heldRefusal(t, parent, "rollback", 422, "E-REQ-006", "릴리스")
	h.setHeldReason(t, parent, "cp-history-regressed")
	h.heldRefusal(t, parent, "skip", 409, "E-PLAN-003", "")
	h.setHeldReason(t, parent, "principal-revoked")
	_, err := h.admin.Exec(h.ctx, "UPDATE codename.operations SET authority_ref=$2 WHERE id=$1", parent, newFixtureID(t))
	require(t, err)
	h.heldRefusal(t, parent, "retry", 422, "E-REQ-006", "원 주체")
	h.heldPlan(t, parent, "skip")
	h.finishFixtureHold(t, parent)

	parent = h.seedAppHold(t, "ai-disabled", h.session.ID)
	_, err = h.admin.Exec(h.ctx, "UPDATE codename.organizations SET ai_write_disabled=true WHERE id=$1", h.orgID())
	require(t, err)
	h.heldRefusal(t, parent, "retry", 422, "E-REQ-006", "AI 쓰기 중지")
	_, err = h.admin.Exec(h.ctx, "UPDATE codename.organizations SET ai_write_disabled=false WHERE id=$1", h.orgID())
	require(t, err)
	retry := h.heldPlan(t, parent, "retry")
	h.apply(t, retry, h.token, "", nil, 403)
	child := h.apply(t, retry, h.token, h.applyProof(t, retry, h.ref, parent), nil, 202)
	h.heldRefusal(t, parent, "retry", 409, "E-PLAN-005", "")
	h.resumeAppHold(t, parent, work.ID(child.Metadata.Uid))
	h.finishFixtureHold(t, parent)
}

func (h *hierarchyFixture) resumeAppHold(t *testing.T, parent, child work.ID) {
	t.Helper()
	worker, err := postgres.OpenWorker(h.ctx, h.workerDSN, h.ref.InstallationID, 3, 30*time.Second)
	require(t, err)
	defer worker.Close()
	var queued ports.DispatchNotice
	worker.ConfigureRolloutContinuation(func(_ context.Context, _ pgx.Tx, notice ports.DispatchNotice) error {
		queued = notice
		return nil
	})
	principal, err := model.NewSubject(model.SubjectID(newFixtureID(t)), model.SubjectSystem)
	require(t, err)
	handled, err := worker.DispatchHeldResolution(h.ctx, principal, ports.DispatchNotice{
		DispatchRef: ports.DispatchRef{OrganizationID: h.orgID()}, OperationID: model.OperationID(child),
		Step: 1, TrustGeneration: 1,
	})
	require(t, err)
	if !handled || queued.OperationID != model.OperationID(parent) {
		t.Fatalf("held retry handled=%t, queued=%+v", handled, queued)
	}
	h.assertOperationPhase(t, "/api/v1/operations/"+parent.String(), "Queued")
	h.assertOperationPhase(t, "/api/v1/operations/"+child.String(), "Succeeded")
}

func (h *hierarchyFixture) heldPlan(t *testing.T, parent work.ID, resolution string) server.ChangePlan {
	t.Helper()
	plan := h.plan(t, "/api/v1/operations/"+parent.String()+"/resolve-held/plan", h.token, heldReasonRequest(resolution), 201)
	if plan.Status == nil {
		t.Fatal("held plan has no status")
	}
	for _, difference := range plan.Status.Diff {
		if difference.Path == "/held-evidence" && difference.After != nil && strings.Contains(difference.After.Text, "미결 서명 의도 없음") {
			return plan
		}
	}
	t.Fatal("held plan did not expose its evidence and prerequisites")
	return server.ChangePlan{}
}

func (h *hierarchyFixture) heldRefusal(t *testing.T, parent work.ID, resolution string, status int, code, detail string) {
	t.Helper()
	var problem server.Problem
	h.callHeaders(t, false, "POST", "/api/v1/operations/"+parent.String()+"/resolve-held/plan", h.token,
		heldReasonRequest(resolution), map[string]string{"Idempotency-Key": rand.Text()}, status, &problem)
	if problem.Code != code || !strings.Contains(problem.Detail, detail) {
		t.Fatalf("resolve %s: %+v, want %s and detail %q", resolution, problem, code, detail)
	}
}

func heldReasonRequest(resolution string) map[string]any {
	return map[string]any{"baseGeneration": 1, "resolution": resolution, "reason": "reviewed incident"}
}

func (h *hierarchyFixture) seedAppHold(t *testing.T, reason string, authority work.ID) work.ID {
	t.Helper()
	plan, operation := newFixtureID(t), newFixtureID(t)
	_, err := h.admin.Exec(h.ctx, `
INSERT INTO codename.change_plans(org_id,id,project_id,environment_id,actor_id,actor_kind,action,subject_kind,subject_id,
 input_digest,diff_digest,plan_digest,typed_input,sanitized_diff,base_generation,base_policy_generation,trust_generation,
 risk_level,impact,change_count,phase,expires_at)
SELECT $1,$2,e.project_id,e.id,$4,'human','planAppDelete','Application',$5,sha256('input'),sha256('diff'),sha256('plan'),
 '{}','[]',1,greatest(g.policy_generation,e.policy_generation),1,'change','instant',1,'Applied',now()+interval '1 minute'
FROM codename.environments e JOIN codename.organizations g ON g.id=e.org_id WHERE (e.org_id,e.id)=($1,$3)`,
		h.orgID(), plan, h.ref.EnvironmentID, h.subject, h.app)
	require(t, err)
	_, err = h.admin.Exec(h.ctx, `
INSERT INTO codename.operations(org_id,id,project_id,environment_id,plan_id,plan_digest,actor_id,subject_kind,
 subject_id,action,scope_kind,authority,authority_ref,trust_generation,policy_generation,phase,reason)
SELECT org_id,$3,project_id,environment_id,id,plan_digest,actor_id,subject_kind,subject_id,action,'environment','managed',
 $4,trust_generation,base_policy_generation,'Held',$5 FROM codename.change_plans WHERE (org_id,id)=($1,$2)`,
		h.orgID(), plan, operation, authority, reason)
	require(t, err)
	_, err = h.admin.Exec(h.ctx, "INSERT INTO codename.operation_index (id,org_id) VALUES($1,$2)", operation, h.orgID())
	require(t, err)
	return operation
}

func (h *hierarchyFixture) setHeldReason(t *testing.T, operation work.ID, reason string) {
	t.Helper()
	_, err := h.admin.Exec(h.ctx, "UPDATE codename.operations SET reason=$2 WHERE id=$1", operation, reason)
	require(t, err)
}

func (h *hierarchyFixture) finishFixtureHold(t *testing.T, operation work.ID) {
	t.Helper()
	_, err := h.admin.Exec(h.ctx, "UPDATE codename.operations SET phase='Cancelled',reason=NULL,finished_at=clock_timestamp() WHERE id=$1", operation)
	require(t, err)
}

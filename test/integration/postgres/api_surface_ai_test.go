//go:build integration

package postgres_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/worker/providers"
	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/domain/operations"
	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/gen/openapi/client"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func (s *surfaces) aiWriteGate(t *testing.T) {
	writer := s.issue(t, identity.TokenSpec{Kind: identity.TokenAI, Scope: s.refAtOrg(),
		Permissions: append([]string{"projects:write", "environments:write", "releases:write", "applications:write"}, readGrants...),
		Toolsets:    allToolsets, Risk: model.RiskDestructive, IPs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
	var before int
	require(t, s.admin.QueryRow(s.ctx, "SELECT count(*) FROM codename.change_plans WHERE org_id=$1", s.orgID()).Scan(&before))
	session := s.mcp(t, writer, allToolsets)
	tools := session.tools()
	for _, op := range s.ops {
		if op.MCP.Exposure == "tool" && op.Risk != "read" && tools[op.MCP.Name] {
			t.Errorf("쓰기 도구 노출: %s", op.MCP.Name)
		}
	}
	attempt := session.call("project_create", map[string]any{"orgId": s.orgID().String(), "Idempotency-Key": "parity-ai-write-gate",
		"body": map[string]any{"name": "ai-write-gate"}})
	apply := session.call("plan_apply", map[string]any{"planId": s.id(t, "planId"), "If-Match": `"sha256:` + strings.Repeat("a", 64) + `"`,
		"Idempotency-Key": "parity-ai-write-gate"})
	var after int
	require(t, s.admin.QueryRow(s.ctx, "SELECT count(*) FROM codename.change_plans WHERE org_id=$1", s.orgID()).Scan(&after))
	if attempt.code() != "E-MCP-001" || apply.code() != "E-MCP-001" || after != before {
		t.Fatalf("AI 쓰기 경로: 생성 %s, 적용 %s, 계획 %d→%d", attempt, apply, before, after)
	}
	// Server boundaries for direct REST: no self approval, no token issuance, and the kill switch applies at once.
	headers := map[string]string{"Idempotency-Key": rand.Text(), "If-Match": `"sha256:` + strings.Repeat("a", 64) + `"`,
		"Codename-Step-Up": strings.Repeat("A", 43)}
	for _, path := range []string{s.org + "/approvals/" + s.id(t, "approvalId") + "/approve", s.org + "/tokens"} {
		if result := s.send(s.ctx, false, "POST", path, writer, map[string]any{"kind": "confirmation"}, headers); result.status < 400 {
			t.Fatalf("AI 자격이 사람 전용 작업에 성공: %s %d", path, result.status)
		}
	}
	var generation int64
	require(t, s.admin.QueryRow(s.ctx, "SELECT policy_generation FROM codename.organizations WHERE id=$1", s.orgID()).Scan(&generation))
	off, _, _ := s.cli(t, s.ops["disableAI"], s.token, fmt.Sprintf(`{"baseGeneration":%d}`, generation), "parity-"+strings.ToLower(rand.Text()))
	if off.code() != "ok" || off.Body.(map[string]any)["disabled"] != true {
		t.Fatalf("CLI 킬 스위치: %s", off)
	}
	started := time.Now()
	var denied struct{ Code string }
	s.callHeaders(t, false, "POST", s.org+"/projects/plan", writer, client.NamedPlan{Name: "after-kill-switch"},
		map[string]string{"Idempotency-Key": rand.Text()}, 403, &denied)
	if denied.Code != "E-AI-001" || time.Since(started) > time.Minute {
		t.Fatalf("킬 스위치 뒤 AI 쓰기: %s", denied.Code)
	}
	if result := session.call("org_show", map[string]any{"orgId": s.orgID().String()}); result.code() != "ok" {
		t.Fatalf("킬 스위치가 읽기 도구까지 막음: %s", result)
	}
}

// SEC-REQ-024: MCP keeps the REST scope and masks canaries and control text that REST stores as untrusted data.
func (s *surfaces) aiRateLimits(t *testing.T) {
	ai := s.issue(t, identity.TokenSpec{Kind: identity.TokenAI, Scope: s.refAtOrg(),
		Permissions: []string{"organizations:read", "projects:write"}, Toolsets: []string{"read", "config"},
		Risk: model.RiskChange, IPs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
	s.assertRate(t, ai, "ai-read", 120, s.ops["getOrg"], "")
	s.assertRate(t, ai, "ai-plan", 20, s.ops["planProjectCreate"], `{"name":"rate-limit","baseGeneration":0}`)
}

func (s *surfaces) assertRate(t *testing.T, token, purpose string, limit int, op surfaceOp, body string) {
	t.Helper()
	// Seed the penultimate slot in the active window so a minute boundary cannot make a load loop flaky.
	var principal string
	require(t, s.admin.QueryRow(s.ctx, "SELECT id::text FROM codename.api_tokens WHERE org_id=$1 AND kind='ai' ORDER BY created_at DESC LIMIT 1",
		s.orgID()).Scan(&principal))
	_, err := s.admin.Exec(s.ctx, `INSERT INTO codename.rate_buckets (org_id, principal_id, purpose, bucket_start, request_count)
SELECT $1,$2,$3,date_trunc('minute',clock_timestamp()) + offset_minute * interval '1 minute',$4
FROM generate_series(0,1) AS offset_minute`, s.orgID(), principal, purpose, limit-1)
	require(t, err)
	first, _ := s.rest(t, op, token, body, rand.Text())
	second, _, _ := s.cli(t, op, token, body, rand.Text())
	if first.code() != "ok" || second.code() != "E-AI-003" {
		t.Fatalf("%s 한도: REST %s, CLI %s", purpose, first, second)
	}
}

func (s *surfaces) aiKillSwitchRace(t *testing.T) {
	writer := s.issue(t, identity.TokenSpec{Kind: identity.TokenAI, Scope: s.refAtOrg(),
		Permissions: []string{"projects:write"}, Toolsets: []string{"config"},
		Risk: model.RiskChange, IPs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
	racer := s.issue(t, identity.TokenSpec{Kind: identity.TokenAI, Scope: s.refAtOrg(),
		Permissions: []string{"projects:write"}, Toolsets: []string{"read", "config"},
		Risk: model.RiskChange, IPs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
	plan := s.plan(t, s.org+"/projects/plan", writer, server.NamedPlan{Name: "before-switch"}, 201)
	var generation int
	require(t, s.admin.QueryRow(s.ctx, "SELECT policy_generation FROM codename.organizations WHERE id=$1", s.orgID()).Scan(&generation))
	payload := server.BaseGeneration{BaseGeneration: generation}
	approver := addPlanApprover(t, s.apiFixture, s.admin, s.installation, s.key)
	approver.login(t, s.apiFixture, time.Now().Unix()/30)
	execute(t, s.ctx, s.admin, `CREATE FUNCTION codename.delay_racing_ai_plan()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_sleep(2.2);
    RETURN NEW;
END
$$`)
	execute(t, s.ctx, s.admin, `CREATE TRIGGER test_racing_ai_plan AFTER INSERT ON codename.change_plans
FOR EACH ROW WHEN (NEW.actor_kind = 'ai' AND NEW.typed_input->>'name' = 'racing-switch')
EXECUTE FUNCTION codename.delay_racing_ai_plan()`)
	defer execute(t, s.ctx, s.admin, "DROP TRIGGER test_racing_ai_plan ON codename.change_plans")
	result := make(chan apiResult, 1)
	go func() {
		result <- s.send(s.ctx, false, "POST", s.org+"/projects/plan", racer,
			server.NamedPlan{Name: "racing-switch"}, map[string]string{"Idempotency-Key": rand.Text()})
	}()
	s.waitForPlanInsert(t)
	var off server.AIDisabled
	s.callHeaders(t, false, "POST", s.org+"/ai/disable", approver.token, payload,
		map[string]string{"Idempotency-Key": rand.Text()}, 200, &off)
	created := <-result
	require(t, created.err)
	if created.status != 201 || !off.Disabled || off.PolicyGeneration != int64(generation) {
		t.Fatalf("중지와 겹친 계획 생성 %d, 중지 응답 %+v", created.status, off)
	}
	var raced server.ChangePlan
	require(t, json.Unmarshal(created.body, &raced))
	for id, owner := range map[string]string{plan.Metadata.Uid.String(): writer, raced.Metadata.Uid.String(): racer} {
		var read server.ChangePlan
		s.call(t, false, "GET", "/api/v1/change-plans/"+id, owner, nil, 200, &read)
		if read.Status.Phase != "Stale" || !slices.ContainsFunc(read.Status.Conditions, func(condition server.Condition) bool {
			return condition.Reason == "ai-disabled"
		}) {
			t.Fatalf("중지 중 계획 상태 %s", read.Status.Phase)
		}
	}
	body, err := json.Marshal(payload)
	require(t, err)
	intent := ports.ActionIntent{Action: "enableAI", Digest: sha256.Sum256(body),
		Resource: ports.ScopedResource{Scope: s.refAtOrg(), Resource: work.ResourceRef{ID: s.orgID()}}}
	on := s.runHumanMutation(t, s.ops["enableAI"], s.token, []string{"--org-id", s.orgID().String()}, string(body), s.prove(t, intent), "ok")
	if on.Body.(map[string]any)["disabled"] != false {
		t.Fatal("AI 쓰기 해제 실패")
	}
	s.apply(t, plan, writer, "", nil, 409)
}

func (s *surfaces) waitForPlanInsert(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var paused bool
		require(t, s.admin.QueryRow(s.ctx, `SELECT EXISTS (SELECT FROM pg_stat_activity
WHERE wait_event = 'PgSleep' AND query LIKE '%INSERT INTO change_plans%')`).Scan(&paused))
		if paused {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("시험 트리거에서 계획 생성 거래가 대기하지 않음")
}

func (s *surfaces) approvedProject(t *testing.T, token, name string) server.ChangePlan {
	t.Helper()
	plan := s.plan(t, s.org+"/projects/plan", token, server.NamedPlan{Name: name}, 201)
	var approval work.ID
	require(t, s.admin.QueryRow(s.ctx, "SELECT id::text FROM codename.approvals WHERE org_id=$1 AND plan_id=$2",
		s.orgID(), plan.Metadata.Uid.String()).Scan((*stringID)(&approval)))
	match := `"` + plan.Status.Digest + `"`
	digest, err := plans.ParseIfMatch(match)
	require(t, err)
	intent, err := plans.ApprovalIntent(s.refAtOrg(), []plans.ApprovalItem{{
		ID: approval, PlanID: model.PlanID(plan.Metadata.Uid), Digest: digest,
	}}, false)
	require(t, err)
	s.runHumanMutation(t, s.ops["approveApproval"], s.token,
		[]string{"--org-id", s.orgID().String(), approval.String(), "--if-match", match}, "{}", s.prove(t, intent), "ok")
	return plan
}

func (s *surfaces) projectWriter(t *testing.T) (string, work.ID) {
	t.Helper()
	token := s.issue(t, identity.TokenSpec{Kind: identity.TokenAI, Scope: s.refAtOrg(),
		Permissions: []string{"projects:write"}, Toolsets: []string{"config"},
		Risk: model.RiskChange, IPs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
	var principal work.ID
	require(t, s.admin.QueryRow(s.ctx, "SELECT id::text FROM codename.api_tokens WHERE org_id=$1 AND kind='ai' ORDER BY created_at DESC LIMIT 1",
		s.orgID()).Scan((*stringID)(&principal)))
	return token, principal
}

func (s *surfaces) aiApplyLimit(t *testing.T) {
	token, principal := s.projectWriter(t)
	_, err := s.admin.Exec(s.ctx, `INSERT INTO codename.rate_buckets (org_id, principal_id, purpose, bucket_start, request_count)
SELECT $1,$2,'ai-apply',date_bin(interval '10 minutes',clock_timestamp(),timestamp with time zone '2000-01-01 UTC') + offset_bucket * interval '10 minutes',9
FROM generate_series(0,1) AS offset_bucket`, s.orgID(), principal)
	require(t, err)
	tenth := s.approvedProject(t, token, "apply-budget-tenth")
	s.apply(t, tenth, token, "", nil, 202)
	eleventh := s.approvedProject(t, token, "apply-budget-eleventh")
	s.requireApplyLimit(t, token, eleventh)
}

func (s *surfaces) requireApplyLimit(t *testing.T, token string, plan server.ChangePlan) {
	t.Helper()
	var problem struct{ Code string }
	s.callHeaders(t, false, "POST", "/api/v1/change-plans/"+plan.Metadata.Uid.String()+"/apply", token, map[string]any{},
		map[string]string{"Idempotency-Key": rand.Text(), "If-Match": `"` + plan.Status.Digest + `"`}, 429, &problem)
	if problem.Code != string(errcode.AI003) || s.approvalPhase(t, plan.Metadata.Uid.String()) != "Approved" {
		t.Fatalf("작업 한도 거부 %s 또는 승인 소비", problem.Code)
	}
}

func (s *surfaces) aiExecutionAfterDisable(t *testing.T) {
	// AIWriteGate leaves this organization disabled; enable it for the admission setup.
	var generation int
	require(t, s.admin.QueryRow(s.ctx, "SELECT policy_generation FROM codename.organizations WHERE id=$1", s.orgID()).Scan(&generation))
	payload, err := json.Marshal(server.BaseGeneration{BaseGeneration: generation})
	require(t, err)
	intent := ports.ActionIntent{Action: "enableAI", Digest: sha256.Sum256(payload),
		Resource: ports.ScopedResource{Scope: s.refAtOrg(), Resource: work.ResourceRef{ID: s.orgID()}}}
	s.runHumanMutation(t, s.ops["enableAI"], s.token, []string{"--org-id", s.orgID().String()}, string(payload), s.prove(t, intent), "ok")

	token, principal := s.projectWriter(t)
	var operation server.Operation
	for i := range 3 {
		pl := s.approvedProject(t, token, fmt.Sprintf("active-budget-%d", i))
		operation = s.apply(t, pl, token, "", nil, 202)
	}
	// Make the successful inline operations available as queued fixtures for the worker,
	// while preserving the accepted plan, principal and trust bindings.
	result, err := s.admin.Exec(s.ctx, `UPDATE codename.operations SET phase='Queued',finished_at=NULL
WHERE org_id=$1 AND actor_id=$2`, s.orgID(), principal)
	require(t, err)
	if result.RowsAffected() != 3 {
		t.Fatalf("활성 작업 시드 %d건", result.RowsAffected())
	}
	fourth := s.approvedProject(t, token, "active-budget-fourth")
	s.requireApplyLimit(t, token, fourth)
	s.assertNoEffectsAfterDisable(t, operation, payload)
}

func (s *surfaces) assertNoEffectsAfterDisable(t *testing.T, operation server.Operation, payload []byte) {
	t.Helper()
	holder := newFixtureID(t)
	opID := model.OperationID(operation.Metadata.Uid)
	var trustGeneration work.Generation
	require(t, s.admin.QueryRow(s.ctx, "SELECT trust_generation FROM codename.operations WHERE org_id=$1 AND id=$2",
		s.orgID(), work.ID(opID)).Scan(&trustGeneration))
	store, err := postgres.OpenWorker(s.ctx, s.workerDSN, s.ref.InstallationID, 2, 10*time.Second)
	require(t, err)
	defer store.Close()
	key := ports.StepKey{OrganizationID: s.orgID(), OperationID: opID, HolderID: holder, TrustGeneration: trustGeneration}
	require(t, store.EnsureStep(s.ctx, key, sha256.Sum256([]byte("ai-kill-probe")), work.ID{}, work.ID{}))

	lease, err := store.Acquire(s.ctx, key)
	require(t, err)
	off, _, _ := s.cli(t, s.ops["disableAI"], s.token, string(payload), rand.Text())
	if off.code() != "ok" {
		t.Fatalf("킬 스위치 응답 %s", off)
	}
	acceptedAt := time.Now()
	if _, err := store.Renew(s.ctx, lease); !errors.Is(err, errcode.WORK003) || !time.Now().Before(lease.ExpiresAt) {
		t.Fatalf("중지 뒤 유효 리스 갱신이 취소되지 않음: %v", err)
	}
	timer := time.NewTimer(time.Minute)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-s.ctx.Done():
		t.Fatal(s.ctx.Err())
	}
	if time.Since(acceptedAt) < time.Minute {
		t.Fatal("AI 중지 수락 뒤 60초 전에 효과를 점검함")
	}
	var signed, writes int
	notice := ports.DispatchNotice{OrganizationID: key.OrganizationID, OperationID: key.OperationID, TrustGeneration: key.TrustGeneration}
	signer := operations.StepHandler{Leases: store, HolderID: holder, RenewEvery: time.Second,
		Execute: func(context.Context, ports.LeaseFence) (ports.StepReceipt, error) {
			signed++
			return ports.StepReceipt{}, nil
		}}
	provider := providers.Dispatch{Leases: store, Holder: holder,
		Resolve: func(context.Context, ports.DispatchNotice) (providers.Effect, error) {
			return func(context.Context, ports.ApprovedStepRef) error { writes++; return nil }, nil
		}}
	for _, dispatch := range []ports.DispatchHandler{signer.Handle, provider.Handle} {
		if err := dispatch(s.ctx, notice); !errors.Is(err, errcode.WORK003) {
			t.Fatalf("중지된 작업의 실행 경계 결과 %v", err)
		}
	}
	var phase, reason string
	require(t, s.admin.QueryRow(s.ctx, "SELECT phase::text,coalesce(reason,cancellation_reason) FROM codename.operations WHERE org_id=$1 AND id=$2",
		s.orgID(), work.ID(opID)).Scan(&phase, &reason))
	if signed != 0 || writes != 0 || (phase != "Cancelled" && phase != "Cancelling") || reason != "ai-disabled" {
		t.Fatalf("중지 60초 뒤 서명 %d건, 공급자 쓰기 %d건, 상태 %s(%s)", signed, writes, phase, reason)
	}
}

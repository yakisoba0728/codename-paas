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
	"sync"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/worker/providers"
	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/domain/operations"
	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/gen/openapi/client"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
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
	var principal string
	require(t, s.admin.QueryRow(s.ctx, "SELECT id::text FROM codename.api_tokens WHERE org_id=$1 AND kind='ai' ORDER BY created_at DESC LIMIT 1",
		s.orgID()).Scan(&principal))
	_, err := s.admin.Exec(s.ctx, `INSERT INTO codename.rate_buckets (org_id, principal_id, purpose, bucket_start, request_count)
VALUES ($1,$2,'ai-read',date_trunc('minute',clock_timestamp()) - interval '2 minutes',120)`, s.orgID(), principal)
	require(t, err)
	s.call(t, false, "GET", s.org, ai, nil, 200, nil)
	var buckets, count int
	var canDelete bool
	require(t, s.admin.QueryRow(s.ctx, `SELECT count(*),coalesce(max(request_count),0),
has_table_privilege('codename_api','codename.rate_buckets','DELETE')
FROM codename.rate_buckets WHERE org_id=$1 AND principal_id=$2 AND purpose='ai-read'`,
		s.orgID(), principal).Scan(&buckets, &count, &canDelete))
	if buckets != 1 || count != 1 || canDelete {
		t.Errorf("읽기 버킷 교체 뒤 행 %d, 요청 %d, API DELETE 권한 %v", buckets, count, canDelete)
	}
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
FROM generate_series(0,1) AS offset_minute
ON CONFLICT (org_id,principal_id,purpose,bucket_start) DO UPDATE SET request_count = excluded.request_count`, s.orgID(), principal, purpose, limit-1)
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
	execute(t, s.ctx, s.admin, `CREATE FUNCTION codename.pause_ai_transaction()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM set_config('lock_timeout', '5s', true);
    PERFORM pg_advisory_xact_lock(6380052);
    RETURN NEW;
END
$$`)
	defer execute(t, s.ctx, s.admin, "DROP FUNCTION codename.pause_ai_transaction()")
	t.Run("CreateFirst", func(t *testing.T) {
		s.aiPlanBeforeStop(t, writer, racer, approver.token, payload, plan)
	})
	t.Run("StopFirst", func(t *testing.T) { s.aiStopBeforePlan(t, racer, approver.token, payload) })
	t.Run("S2PlansFirst", func(t *testing.T) { s.aiStopNegativeControl(t, pgx.ReadCommitted) })
	t.Run("S3RepeatableRead", func(t *testing.T) { s.aiStopNegativeControl(t, pgx.RepeatableRead) })
}

func (s *surfaces) aiPlanBeforeStop(t *testing.T, writer, racer, disabler string, payload server.BaseGeneration, plan server.ChangePlan) {
	t.Helper()
	execute(t, s.ctx, s.admin, `CREATE TRIGGER test_racing_ai_plan BEFORE INSERT ON codename.change_plans
FOR EACH ROW WHEN (NEW.actor_kind = 'ai' AND NEW.typed_input->>'name' = 'racing-switch')
EXECUTE FUNCTION codename.pause_ai_transaction()`)
	defer execute(t, s.ctx, s.admin, "DROP TRIGGER test_racing_ai_plan ON codename.change_plans")
	release := s.holdAITransaction(t)
	defer release()
	create := s.asyncAIMutation("/projects/plan", racer, server.NamedPlan{Name: "racing-switch"})
	s.waitForDBLock(t, "%INSERT INTO change_plans%")
	stop := s.asyncAIMutation("/ai/disable", disabler, payload)
	s.waitForDBLock(t, "%SELECT pg_advisory_xact_lock(hashtextextended%")
	// Hold the overlapping requests beyond the ordinary one-second lock timeout.
	time.Sleep(1100 * time.Millisecond)
	release()
	s.requireAIStopped(t, <-stop, payload)
	created := <-create
	require(t, created.err)
	if created.status != 201 {
		t.Fatalf("중지보다 앞선 계획 생성 HTTP %d", created.status)
	}
	var raced server.ChangePlan
	require(t, json.Unmarshal(created.body, &raced))
	for id, owner := range map[string]string{plan.Metadata.Uid.String(): writer, raced.Metadata.Uid.String(): racer} {
		var read server.ChangePlan
		s.call(t, false, "GET", "/api/v1/change-plans/"+id, owner, nil, 200, &read)
		var reason string
		var staleAt time.Time
		require(t, s.admin.QueryRow(s.ctx, "SELECT stale_reason,stale_at FROM codename.change_plans WHERE org_id=$1 AND id=$2",
			s.orgID(), id).Scan(&reason, &staleAt))
		if read.Status.Phase != "Stale" || reason != "ai-disabled" || !slices.ContainsFunc(read.Status.Conditions, func(condition server.Condition) bool {
			return condition.Reason == reason && condition.LastTransitionTime.Equal(staleAt)
		}) {
			t.Fatalf("중지 중 계획 상태 %s", read.Status.Phase)
		}
	}
	s.enableAIForRace(t, payload)
	s.apply(t, plan, writer, "", nil, 409)
}

func (s *surfaces) aiStopBeforePlan(t *testing.T, racer, disabler string, payload server.BaseGeneration) {
	t.Helper()
	execute(t, s.ctx, s.admin, `CREATE TRIGGER test_racing_ai_stop AFTER UPDATE OF ai_write_disabled ON codename.organizations
FOR EACH ROW WHEN (NEW.ai_write_disabled AND NOT OLD.ai_write_disabled)
EXECUTE FUNCTION codename.pause_ai_transaction()`)
	defer execute(t, s.ctx, s.admin, "DROP TRIGGER test_racing_ai_stop ON codename.organizations")
	release := s.holdAITransaction(t)
	defer release()
	stop := s.asyncAIMutation("/ai/disable", disabler, payload)
	s.waitForDBLock(t, "%UPDATE organizations SET ai_write_disabled%")
	create := s.asyncAIMutation("/projects/plan", racer, server.NamedPlan{Name: "plan-after-stop-lock"})
	s.waitForDBLock(t, "%SELECT pg_advisory_xact_lock(hashtextextended%")
	release()
	s.requireAIStopped(t, <-stop, payload)
	denied := <-create
	require(t, denied.err)
	var problem server.Problem
	require(t, json.Unmarshal(denied.body, &problem))
	if denied.status != 403 || string(problem.Code) != string(errcode.AI001) {
		t.Fatalf("중지가 잠근 뒤 시작된 계획: HTTP %d, 코드 %s", denied.status, problem.Code)
	}
	s.enableAIForRace(t, payload)
}

func (s *surfaces) holdAITransaction(t *testing.T) func() {
	t.Helper()
	execute(t, s.ctx, s.admin, "SELECT pg_advisory_lock(6380052)")
	return sync.OnceFunc(func() { execute(t, s.ctx, s.admin, "SELECT pg_advisory_unlock(6380052)") })
}

func (s *surfaces) asyncAIMutation(path, token string, body any) <-chan apiResult {
	result := make(chan apiResult, 1)
	go func() {
		result <- s.send(s.ctx, false, "POST", s.org+path, token, body, map[string]string{"Idempotency-Key": rand.Text()})
	}()
	return result
}

func (s *surfaces) requireAIStopped(t *testing.T, result apiResult, payload server.BaseGeneration) {
	t.Helper()
	require(t, result.err)
	var off server.AIDisabled
	require(t, json.Unmarshal(result.body, &off))
	if result.status != 200 || !off.Disabled || off.PolicyGeneration != int64(payload.BaseGeneration) {
		t.Fatalf("AI 중지 HTTP %d, 응답 %+v", result.status, off)
	}
}

func (s *surfaces) enableAIForRace(t *testing.T, payload server.BaseGeneration) {
	t.Helper()
	body, err := json.Marshal(payload)
	require(t, err)
	intent := ports.ActionIntent{Action: "enableAI", Digest: sha256.Sum256(body),
		Resource: ports.ScopedResource{Scope: s.refAtOrg(), Resource: work.ResourceRef{ID: s.orgID()}}}
	on := s.runHumanMutation(t, s.ops["enableAI"], s.token, []string{"--org-id", s.orgID().String()}, string(body), s.prove(t, intent), "ok")
	if on.Body.(map[string]any)["disabled"] != false {
		t.Fatal("AI 쓰기 해제 실패")
	}
}

func (s *surfaces) waitForDBLock(t *testing.T, queryPattern string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var paused bool
		require(t, s.admin.QueryRow(s.ctx, `SELECT EXISTS (SELECT FROM pg_stat_activity
WHERE wait_event_type = 'Lock' AND query LIKE $1)`, queryPattern).Scan(&paused))
		if paused {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("PostgreSQL 잠금 대기 없음: %s", queryPattern)
}

func (s *surfaces) aiStopNegativeControl(t *testing.T, isolation pgx.TxIsoLevel) {
	t.Helper()
	ctx, cancel := context.WithTimeout(s.ctx, 8*time.Second)
	defer cancel()
	org := pgtype.UUID{Bytes: s.other, Valid: true}
	plan := newFixtureID(t)
	create := s.beginAIControlTx(t, ctx, pgx.ReadCommitted)
	defer create.Rollback(ctx)
	createQueries := sqlgen.New(create)
	state, err := createQueries.LockTokenScope(ctx, sqlgen.LockTokenScopeParams{
		OrgID: org, InstallationID: pgtype.UUID{Bytes: s.installation, Valid: true},
	})
	require(t, err)
	if state.AiWriteDisabled {
		t.Fatal("음성 대조군의 조직이 이미 중지됨")
	}
	_, err = create.Exec(ctx, `INSERT INTO change_plans
(org_id,id,actor_id,actor_kind,action,subject_kind,subject_id,input_digest,diff_digest,plan_digest,
 typed_input,sanitized_diff,base_generation,base_policy_generation,trust_generation,risk_level,impact,change_count,phase,expires_at)
VALUES ($1,$2,$2,'ai','planProjectCreate','Organization',$1,sha256('input'),sha256('diff'),sha256('plan'),
 '{}','[]',0,1,1,'change','instant',1,'Planned',clock_timestamp()+interval '5 minutes')`, org, plan)
	require(t, err)

	stop := s.beginAIControlTx(t, ctx, isolation)
	defer stop.Rollback(ctx)
	stopQueries := sqlgen.New(stop)
	if isolation == pgx.ReadCommitted {
		require(t, stopQueries.StaleDisabledAIPlans(ctx, org))
	}
	updated := make(chan struct{})
	var updateErr error
	go func() {
		defer close(updated)
		_, updateErr = stopQueries.SetOrganizationAI(ctx, sqlgen.SetOrganizationAIParams{
			OrgID: org, BaseGeneration: state.OPolicyGeneration, Disabled: true,
		})
	}()
	defer func() {
		_ = create.Rollback(ctx)
		<-updated
	}()
	s.waitForDBLock(t, "%UPDATE organizations SET ai_write_disabled%")
	require(t, create.Commit(ctx))
	<-updated
	require(t, updateErr)
	if isolation == pgx.RepeatableRead {
		require(t, stopQueries.StaleDisabledAIPlans(ctx, org))
	}
	require(t, stop.Commit(ctx))
	defer func() {
		_, err := s.admin.Exec(s.ctx, "UPDATE codename.organizations SET ai_write_disabled=false WHERE id=$1", org)
		require(t, err)
	}()
	var phase string
	require(t, s.admin.QueryRow(ctx, "SELECT phase FROM codename.change_plans WHERE org_id=$1 AND id=$2", org, plan).Scan(&phase))
	if phase != "Planned" {
		t.Fatalf("음성 대조군 %s에서 겹친 계획 상태 %s, want Planned", isolation, phase)
	}
}

func (s *surfaces) beginAIControlTx(t *testing.T, ctx context.Context, isolation pgx.TxIsoLevel) pgx.Tx {
	t.Helper()
	connection := connect(t, ctx, s.apiDSN)
	tx, err := connection.BeginTx(ctx, pgx.TxOptions{IsoLevel: isolation})
	require(t, err)
	_, err = tx.Exec(ctx, "SET LOCAL ROLE codename_api")
	require(t, err)
	_, err = tx.Exec(ctx, "SET LOCAL search_path = codename, pg_catalog")
	require(t, err)
	_, err = tx.Exec(ctx, "SELECT set_config('app.org_id',$1,true)", s.other.String())
	require(t, err)
	return tx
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
	s.refusedAppliesSpendBudget(t)
}

// R6ABV-001: the budget is counted where an apply enters, so applies refused for a missing approval exhaust
// it like accepted ones.
func (s *surfaces) refusedAppliesSpendBudget(t *testing.T) {
	const window = `SELECT date_bin(interval '10 minutes',clock_timestamp(),timestamp with time zone '2000-01-01 UTC')`
	for {
		var started, finished time.Time
		require(t, s.admin.QueryRow(s.ctx, window).Scan(&started))
		token, principal := s.projectWriter(t)
		plan := s.plan(t, s.org+"/projects/plan", token, server.NamedPlan{Name: "refused-" + strings.ToLower(rand.Text())}, 201)
		codes := make([]string, 11)
		for i := range codes {
			result := s.send(s.ctx, false, "POST", "/api/v1/change-plans/"+plan.Metadata.Uid.String()+"/apply", token, map[string]any{},
				map[string]string{"Idempotency-Key": rand.Text(), "If-Match": `"` + plan.Status.Digest + `"`})
			require(t, result.err)
			var problem struct{ Code string }
			require(t, json.Unmarshal(result.body, &problem))
			codes[i] = fmt.Sprintf("%d %s", result.status, problem.Code)
		}
		require(t, s.admin.QueryRow(s.ctx, window).Scan(&finished))
		if !finished.Equal(started) {
			continue // the ten-minute window rolled over between the requests
		}
		var buckets, counted int
		require(t, s.admin.QueryRow(s.ctx, `SELECT count(*),coalesce(sum(request_count),0) FROM codename.rate_buckets
WHERE org_id=$1 AND principal_id=$2 AND purpose='ai-apply'`, s.orgID(), principal).Scan(&buckets, &counted))
		want := append(slices.Repeat([]string{"403 E-APPROVAL-001"}, 10), "429 E-AI-003")
		if !slices.Equal(codes, want) || buckets != 1 || counted != 10 || s.approvalPhase(t, plan.Metadata.Uid.String()) != "Pending" {
			t.Fatalf("승인 없는 적용 11건: %v, 버킷 %d행 %d회", codes, buckets, counted)
		}
		return
	}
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
		// Requeue each inline success as a worker fixture that keeps the accepted plan, principal and trust
		// bindings. The next apply then meets i+1 active operations: two are admitted, three are not.
		result, err := s.admin.Exec(s.ctx, `UPDATE codename.operations SET phase='Queued',finished_at=NULL
WHERE org_id=$1 AND actor_id=$2`, s.orgID(), principal)
		require(t, err)
		if result.RowsAffected() != int64(i+1) {
			t.Fatalf("활성 작업 시드 %d건", result.RowsAffected())
		}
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

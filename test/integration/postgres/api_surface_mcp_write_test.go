//go:build integration

package postgres_test

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/policy"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
)

func (s *surfaces) mcpWriteTools(t *testing.T) {
	t.Run("TokenCatalog", s.mcpTokenCatalog)
	t.Run("ProviderAccountConnect", s.mcpProviderPlan)
	t.Run("BackupVerify", s.mcpBackupPlan)
}

func (s *surfaces) mcpTokenCatalog(t *testing.T) {
	token := s.newReader(t, []string{"read", "deploy"})
	tools := s.mcp(t, token, nil).tools()
	if len(tools) != 64 || !tools["org_show"] || tools["app_deploy"] || tools["plan_apply"] {
		t.Fatalf("읽기 토큰 기본 도구 %d개, org_show=%t, app_deploy=%t, plan_apply=%t",
			len(tools), tools["org_show"], tools["app_deploy"], tools["plan_apply"])
	}

	limited := s.issue(t, identity.TokenSpec{Kind: identity.TokenAI, Scope: s.refAtOrg(),
		Permissions: []string{"releases:write", "organizations:read"}, Toolsets: []string{"read", "deploy"},
		Risk: model.RiskSafe, IPs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
	want := []string{"app_restart", "app_scale", "org_list", "org_show", "plan_apply", "plan_show", "release_rollback"}
	if got := slices.Sorted(maps.Keys(s.mcp(t, limited, nil).tools())); !slices.Equal(got, want) {
		t.Fatalf("safe 토큰 기본 도구: %v, 예상 %v", got, want)
	}

	permissions := map[string]bool{}
	names := map[string]bool{}
	for _, op := range s.ops {
		if op.MCP.Exposure != "tool" {
			continue
		}
		names[op.MCP.Name] = true
		rule, ok := policy.Lookup(model.Action(op.ID))
		if !ok {
			t.Fatalf("도구 %s의 정책 없음", op.MCP.Name)
		}
		if !strings.HasPrefix(rule.Permission, "plan-original:") && rule.Permission != "secrets:write-value" {
			permissions[rule.Permission] = true
		}
	}
	full := s.issue(t, identity.TokenSpec{Kind: identity.TokenAI, Scope: s.refAtOrg(),
		Permissions: slices.Sorted(maps.Keys(permissions)), Toolsets: allToolsets,
		Risk: model.RiskDestructive, IPs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
	// The token contract allows up to 32 permissions. Cover the final permission with a separate token.
	got := s.mcp(t, full, allToolsets).tools()
	if len(got) != 99 || got["secret_set"] {
		t.Fatalf("32개 권한의 MCP 카탈로그 %d개, secret_set=%t", len(got), got["secret_set"])
	}
	secret := s.mcpWriter(t, s.refAtOrg(), "secrets:write-value", "config", model.RiskSensitive)
	maps.Copy(got, s.mcp(t, secret, []string{"config"}).tools())
	if len(got) != 100 || !maps.Equal(got, names) {
		t.Fatalf("두 토큰의 MCP 도구 합집합 %d개, 예상 %d개", len(got), len(names))
	}
}

func (s *surfaces) mcpWriter(t *testing.T, scope model.ScopeRef, permission, set string, risk model.Risk) string {
	t.Helper()
	return s.issue(t, identity.TokenSpec{Kind: identity.TokenAI, Scope: scope,
		Permissions: []string{permission}, Toolsets: []string{set}, Risk: risk,
		IPs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
}

func (s *surfaces) mcpProviderPlan(t *testing.T) {
	_, keys := s.edgeCheckKeys(t, "provider-cloudflare")
	version := s.seedProviderVersion(t, keys, "provider-cloudflare", "provider-parity-fixture")
	body, err := json.Marshal(server.ProviderAccountPlan{Name: "mcp-provider", Spec: server.ProviderAccountSpec{
		Type: "cloudflare", AccountId: fakeCFAccount, CredentialRef: server.UID(version.VersionID),
	}})
	require(t, err)
	op := s.ops["planProviderAccountConnect"]
	args := s.toolArguments(t, op, string(body))
	args["Idempotency-Key"] = rand.Text()
	denied := s.mcpWriter(t, s.refAtOrg(), "providers:write", "deploy", model.RiskSensitive)
	if result := s.mcp(t, denied, []string{"routes"}).call(op.MCP.Name, args); result.code() != "E-MCP-001" {
		t.Fatalf("routes 범위가 없는 토큰의 공급자 계획: %s", result)
	}
	writer := s.issue(t, identity.TokenSpec{Kind: identity.TokenAI, Scope: s.refAtOrg(),
		Permissions: []string{"providers:write", "releases:write"}, Toolsets: []string{"routes", "deploy", "read"}, Risk: model.RiskSensitive,
		IPs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
	session := s.mcp(t, writer, []string{"routes"})
	plan := s.compareMCPPlan(t, op, session, writer, string(body))
	if plan.Status.Risk != "sensitive" || plan.Status.Phase != "AwaitingApproval" {
		t.Fatalf("공급자 계획의 등급·승인 상태: %s, %s", plan.Status.Risk, plan.Status.Phase)
	}
	args = map[string]any{"planId": plan.Metadata.Uid.String(), "If-Match": `"` + plan.Status.Digest + `"`,
		"Idempotency-Key": rand.Text()}
	show := map[string]any{"planId": plan.Metadata.Uid.String()}
	t.Run("OriginalToolset", func(t *testing.T) {
		deploy := s.mcp(t, writer, []string{"deploy"})
		assertDenied := func(t *testing.T, name string, args map[string]any) {
			t.Helper()
			if !deploy.tools()[name] {
				t.Fatalf("deploy 묶음에서 %s 누락", name)
			}
			before := s.effects(t)
			denied := deploy.call(name, args)
			// Only the plan metadata lookup reaches REST.
			if delta := s.effects(t).minus(before); denied.code() != "E-AI-002" || delta != (effects{Audits: 1}) {
				t.Errorf("routes 계획의 %s를 deploy에서 호출: %s, 감사·효과 %+v", name, denied, delta)
			}
		}
		t.Run("plan_show", func(t *testing.T) { assertDenied(t, "plan_show", show) })
		t.Run("plan_apply", func(t *testing.T) { assertDenied(t, "plan_apply", args) })
	})
	t.Run("PlanShowReadToolsets", func(t *testing.T) {
		reader := s.mcp(t, writer, []string{"read"})
		original, fallback := session.call("plan_show", show), reader.call("plan_show", show)
		if !original.OK || !reflect.DeepEqual(original, fallback) || reader.tools()["plan_apply"] {
			t.Fatalf("routes·read 묶음의 계획 조회: %s, %s", original, fallback)
		}
	})

	before := s.effects(t)
	if result := session.call("plan_apply", args); result.code() != "E-APPROVAL-001" {
		t.Fatalf("사람 승인 전 민감한 계획 적용: %s", result)
	}
	if s.effects(t).minus(before).Operations != 0 {
		t.Fatal("승인 전 작업 생성")
	}
	approval := s.pendingPlanApproval(t, plan)
	intent, err := plans.ApprovalIntent(s.refAtOrg(), []plans.ApprovalItem{approval}, false)
	require(t, err)
	s.runHumanMutation(t, s.ops["approveApproval"], s.token,
		[]string{approval.ID.String(), "--org-id", s.orgID().String(), "--if-match", plans.ETag(approval.Digest)},
		"{}", s.prove(t, intent), "ok")
	// Failed authorizations do not bind an idempotency key.
	before = s.effects(t)
	applied := session.call("plan_apply", args)
	replayed := session.call("plan_apply", args)
	if !applied.OK || !reflect.DeepEqual(applied, replayed) || s.effects(t).minus(before) != (effects{Audits: 4, Operations: 1}) ||
		s.approvalPhase(t, plan.Metadata.Uid.String()) != "Consumed" {
		t.Fatalf("MFA 승인 후 적용·재전송: %s, %s", applied, replayed)
	}
}

func (s *surfaces) mcpBackupPlan(t *testing.T) {
	own := seedBackupResources(t, s.ctx, s.admin, s.installation, s.orgID(), s.subject)
	other := seedBackupResources(t, s.ctx, s.admin, s.installation, s.other, s.subject)
	seedBackupCheckpoint(t, s.ctx, s.admin, s.installation, s.orgID(), 1)
	location := sha256.Sum256([]byte("codename/backup-location/v1\x00https://s3.example.test\x00backup-bucket\x00cp"))
	_, err := s.admin.Exec(s.ctx, `UPDATE codename.backups SET archive_destination_id=$3, archive_location_digest=$4
WHERE org_id=$1 AND id=$2`, s.orgID(), own.backup, own.destination, location[:])
	require(t, err)
	previous := s.ids["backupId"]
	s.ids["backupId"] = own.backup.String()
	t.Cleanup(func() { s.ids["backupId"] = previous })
	writer := s.mcpWriter(t, s.refAtOrg(), "backups:write", "backups", model.RiskSafe)
	session := s.mcp(t, writer, []string{"backups"})
	op := s.ops["planBackupVerify"]
	body := `{"baseGeneration":1}`
	plan := s.compareMCPPlan(t, op, session, writer, body)
	if plan.Status.Risk != "safe" {
		t.Fatalf("백업 검증 계획의 위험 등급: %s", plan.Status.Risk)
	}
	args := s.toolArguments(t, op, body)
	args["Idempotency-Key"] = rand.Text()
	args["backupId"] = other.backup.String()
	if result := session.call(op.MCP.Name, args); result.code() != "E-RES-001" {
		t.Fatalf("범위 밖 백업 검증 계획: %s", result)
	}
}

func (s *surfaces) compareMCPPlan(t *testing.T, op surfaceOp, session *mcpSession, token, body string) server.ChangePlan {
	t.Helper()
	key := "parity-" + strings.ToLower(rand.Text())
	args := s.toolArguments(t, op, body)
	args["Idempotency-Key"] = key
	before := s.effects(t)
	mcp := session.call(op.MCP.Name, args)
	afterMCP := s.effects(t)
	rest, status := s.rest(t, op, token, body, key)
	afterREST := s.effects(t)
	cli, exit, _ := s.cli(t, op, token, body, key)
	compareRow(t, op.ID, "ok", true,
		answer{"MCP", mcp, -1, -1, afterMCP.minus(before)},
		answer{"REST", rest, status, -1, afterREST.minus(afterMCP)},
		answer{"CLI", cli, -1, exit, s.effects(t).minus(afterREST)})
	data, err := json.Marshal(mcp.Body)
	require(t, err)
	var plan server.ChangePlan
	require(t, json.Unmarshal(data, &plan))
	if plan.Metadata.Uid == (server.UID{}) {
		t.Fatal("MCP 계획 ID 누락")
	}
	return plan
}

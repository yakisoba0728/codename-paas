//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/client/cli"
	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func (s *surfaces) approvedPlanApply(t *testing.T) {
	ai := s.issue(t, identity.TokenSpec{Kind: identity.TokenAI, Scope: s.refAtOrg(), Permissions: []string{"projects:write"},
		Toolsets: []string{"config"}, Risk: model.RiskChange, IPs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
	planned := s.plan(t, s.org+"/projects/plan", ai, server.NamedPlan{Name: "mcp-approved"}, 201)
	plan := planned.Metadata.Uid.String()
	apply := func(key string, status int, out any) {
		s.callHeaders(t, false, "POST", "/api/v1/change-plans/"+plan+"/apply", ai, map[string]any{},
			map[string]string{"If-Match": `"` + planned.Status.Digest + `"`, "Idempotency-Key": key}, status, out)
	}
	var problem struct{ Code string }
	if apply(rand.Text(), 403, &problem); problem.Code != "E-APPROVAL-001" {
		t.Fatalf("승인 전 적용: %s", problem.Code)
	}
	var approval string
	require(t, s.admin.QueryRow(s.ctx, "SELECT id::text FROM codename.approvals WHERE org_id=$1 AND plan_id=$2", s.orgID(), plan).Scan(&approval))
	id, err := work.ParseID(approval)
	require(t, err)
	digest, err := plans.ParseIfMatch(`"` + planned.Status.Digest + `"`)
	require(t, err)
	intent, err := plans.ApprovalIntent(s.refAtOrg(), []plans.ApprovalItem{{ID: id, PlanID: model.PlanID(planned.Metadata.Uid), Digest: digest}}, false)
	require(t, err)
	path := s.org + "/approvals/" + approval + "/approve"
	headers := func() map[string]string {
		return map[string]string{"If-Match": plans.ETag(digest), "Idempotency-Key": rand.Text(), "Codename-Step-Up": s.prove(t, intent)}
	}
	if result := s.send(s.ctx, false, "POST", path, ai, map[string]string{}, headers()); result.status < 400 || s.approvalPhase(t, plan) != "Pending" {
		t.Fatalf("AI 자격의 승인: HTTP %d, 승인 %s", result.status, s.approvalPhase(t, plan))
	}
	s.runHumanMutation(t, s.ops["approveApproval"], s.token, []string{approval, "--org-id", s.orgID().String(), "--if-match", plans.ETag(digest)}, "{}", s.prove(t, intent), "ok")
	apply(rand.Text(), 202, nil)
	if apply(rand.Text(), 409, &problem); problem.Code != "E-PLAN-005" {
		t.Fatalf("승인 재사용: %s", problem.Code)
	}
	var operations int
	require(t, s.admin.QueryRow(s.ctx, "SELECT count(*) FROM codename.operations WHERE org_id=$1 AND plan_id=$2", s.orgID(), plan).Scan(&operations))
	if phase := s.approvalPhase(t, plan); phase != "Consumed" || operations != 1 {
		t.Fatalf("결속 승인 소비: 승인 %s, 작업 %d개", phase, operations)
	}
}

func (s *surfaces) approvalPhase(t *testing.T, plan string) string {
	t.Helper()
	var phase string
	require(t, s.admin.QueryRow(s.ctx, "SELECT phase::text FROM codename.approvals WHERE org_id=$1 AND plan_id=$2", s.orgID(), plan).Scan(&phase))
	return phase
}

// D-063 4: an AI credential delegated for writes still reaches no write tool, and the kill switch holds REST writes.
func (s *apiFixture) runHumanMutation(t *testing.T, op surfaceOp, token string, args []string, body, proof, want string) outcome {
	t.Helper()
	var stdout, stderr bytes.Buffer
	options := s.cliOptions(token, strings.NewReader(proof+"\n"), &stdout, &stderr)
	options.SaveToken = func(context.Context, cli.Connection, string, secretvalue.Value) error { return nil }
	args = slices.Concat(strings.Fields(op.Command), []string{"-o", "json", "--step-up-stdin"}, args)
	if op.Body {
		path := filepath.Join(t.TempDir(), "request.json")
		require(t, os.WriteFile(path, []byte(body), 0o600))
		args = append(args, "--request-file", path)
	}
	exit := cli.Run(s.ctx, args, options)
	result := decodeOutcome(t, exit == 0, "", stdout.Bytes())
	if result.Code != want || strings.Contains(stdout.String()+stderr.String(), proof) {
		t.Fatalf("%s 결과 %s (종료 %d), 예상 %s", op.ID, result, exit, want)
	}
	return result
}

func (s *surfaces) humanCommands(t *testing.T) {
	t.Run("SessionAndStepUp", s.cliSession)
	t.Run("Token", s.cliToken)
	t.Run("InvalidProofParity", s.humanProofParity)
	t.Run("Decisions", s.humanDecisions)
}

func (s *surfaces) cliSession(t *testing.T) {
	var token string
	resetTOTP := func() string {
		t.Helper()
		_, err := s.admin.Exec(s.ctx, "UPDATE codename.users SET last_totp_step=NULL WHERE id=$1", s.subject)
		require(t, err)
		return s.code(time.Now().Unix() / 30)
	}
	run := func(args []string, input string) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		options := s.cliOptions(token, strings.NewReader(input), &stdout, &stderr)
		options.SaveSession = func(_ context.Context, _ cli.SavedContext, _ cli.Connection, value secretvalue.Value) error {
			return value.Reveal(func(raw []byte) error { token = string(raw); return nil })
		}
		args = append(args, "-o", "json")
		if exit := cli.Run(s.ctx, args, options); exit != 0 {
			t.Fatalf("CLI %v 종료 %d: %s", args[:2], exit, stderr.String())
		}
		if strings.Contains(stdout.String()+stderr.String(), token) || strings.Contains(stdout.String()+stderr.String(), s.password) {
			t.Fatal("CLI 출력에 자격이 포함됨")
		}
	}
	run([]string{"auth", "login", "--account", apiAccount, "--from-stdin"}, s.password+"\n"+resetTOTP()+"\n")
	previous := token
	run([]string{"auth", "reauth", "--from-stdin"}, s.password+"\n"+resetTOTP()+"\n")
	s.call(t, false, http.MethodGet, "/api/v1/auth/session", previous, nil, 401, nil)
	dir := t.TempDir()
	intent, proof := filepath.Join(dir, "intent.json"), filepath.Join(dir, "proof")
	require(t, os.WriteFile(intent, []byte(fmt.Sprintf(`{"operation":"enableAI","orgRef":%q,"targetRef":%q,"requestDigest":"sha256:%s"}`,
		s.orgID(), s.orgID(), strings.Repeat("a", 64))), 0o600))
	run([]string{"auth", "reauth", "--step-up", intent, "--proof-file", proof, "--from-stdin"}, resetTOTP()+"\n")
	info, err := os.Stat(proof)
	require(t, err)
	if info.Mode().Perm() != 0o600 {
		t.Fatal("MFA 증명 파일에 접근 권한이 과도함")
	}
	run([]string{"auth", "logout"}, "")
	s.call(t, false, http.MethodGet, "/api/v1/auth/session", token, nil, 401, nil)
}

func (s *surfaces) cliToken(t *testing.T) {
	ref := s.refAtOrg()
	spec := identity.TokenSpec{Kind: identity.TokenPAT, Scope: ref, Permissions: []string{"organizations:read"}}
	intent, err := identity.TokenIntent(spec)
	require(t, err)
	result := s.runHumanMutation(t, s.ops["createToken"], s.token, []string{
		"--org-id", s.orgID().String(), "--kind", "pat", "--credential-ref", "fixture-token",
	}, `{"kind":"pat","scopes":["organizations:read"]}`, s.prove(t, intent), "ok")
	uid := result.Body.(map[string]any)["metadata"].(map[string]any)["uid"].(string)
	tokenID, err := work.ParseID(uid)
	require(t, err)
	intent, err = identity.RevokeTokenIntent(ref, tokenID)
	require(t, err)
	result = s.runHumanMutation(t, s.ops["revokeToken"], s.token, []string{"--org-id", s.orgID().String(), uid}, "{}", s.prove(t, intent), "ok")
	if result.Body.(map[string]any)["revokedAt"] == nil {
		t.Fatal("회수 시각이 없음")
	}
}

func (s *surfaces) humanProofParity(t *testing.T) {
	proof := strings.Repeat("A", 43)
	for _, id := range []string{"approveApproval", "denyApproval", "approveApprovalBatch", "approveEnrollment", "enableAI"} {
		t.Run(id, func(t *testing.T) {
			op := s.ops[id]
			path, extra := op.Path, []string(nil)
			for _, parameter := range pathParameter.FindAllStringSubmatch(path, -1) {
				uid := s.id(t, parameter[1])
				path = strings.Replace(path, parameter[0], uid, 1)
				if parameter[1] == "orgId" {
					extra = append(extra, "--org-id", uid)
				} else {
					extra = append(extra, uid)
				}
			}
			digest := `"sha256:` + strings.Repeat("a", 64) + `"`
			headers := map[string]string{"Codename-Step-Up": proof, "Idempotency-Key": rand.Text()}
			body := "{}"
			switch id {
			case "approveApproval", "denyApproval":
				extra = append(extra, "--if-match", digest)
				headers["If-Match"] = digest
			case "enableAI":
				body = `{"baseGeneration":1}`
			case "approveEnrollment":
				body = `{"baseGeneration":1,"fingerprint":` + digest + "}"
			}
			result := s.send(s.ctx, false, op.Method, path, s.token, json.RawMessage(body), headers)
			require(t, result.err)
			rest := decodeOutcome(t, result.status < 300, "", result.body)
			if rest.Code == "ok" || rest.Code == "" {
				t.Fatalf("MFA 거부 응답이 아님: %s", rest)
			}
			s.runHumanMutation(t, op, s.token, extra, body, proof, rest.Code)
		})
	}
}

func (s *surfaces) humanDecisions(t *testing.T) {
	ai, _ := s.projectWriter(t)
	item := func(name string) plans.ApprovalItem {
		t.Helper()
		plan := s.plan(t, s.org+"/projects/plan", ai, server.NamedPlan{Name: name}, 201)
		var id work.ID
		require(t, s.admin.QueryRow(s.ctx, "SELECT id::text FROM codename.approvals WHERE org_id=$1 AND plan_id=$2",
			s.orgID(), plan.Metadata.Uid.String()).Scan((*stringID)(&id)))
		digest, err := plans.ParseIfMatch(`"` + plan.Status.Digest + `"`)
		require(t, err)
		return plans.ApprovalItem{ID: id, PlanID: model.PlanID(plan.Metadata.Uid), Digest: digest}
	}
	denied := item("cli-deny")
	intent, err := plans.ApprovalIntent(s.refAtOrg(), []plans.ApprovalItem{denied}, true)
	require(t, err)
	s.runHumanMutation(t, s.ops["denyApproval"], s.token,
		[]string{"--org-id", s.orgID().String(), denied.ID.String(), "--if-match", plans.ETag(denied.Digest)},
		"{}", s.prove(t, intent), "ok")
	if s.approvalPhase(t, work.ID(denied.PlanID).String()) != "Denied" {
		t.Fatal("CLI 거절이 저장되지 않음")
	}
	batched := item("cli-batch")
	intent, err = plans.ApprovalBatchIntent(s.refAtOrg(), []plans.ApprovalItem{batched})
	require(t, err)
	body, err := json.Marshal(server.ApproveApprovalBatchInput{Items: []server.ApprovalBatchItem{{
		ApprovalId: server.UID(batched.ID), PlanDigest: "sha256:" + batched.Digest.String(),
	}}})
	require(t, err)
	s.runHumanMutation(t, s.ops["approveApprovalBatch"], s.token, nil, string(body), s.prove(t, intent), "ok")
	if s.approvalPhase(t, work.ID(batched.PlanID).String()) != "Approved" {
		t.Fatal("CLI 일괄 승인이 저장되지 않음")
	}
	s.cliEnrollmentApproval(t)
}

func (s *surfaces) cliEnrollmentApproval(t *testing.T) {
	t.Helper()
	enrollment := newFixtureID(t)
	_, err := s.admin.Exec(s.ctx, `INSERT INTO codename.enrollments(org_id,id,target_id,requested_roles,token_mac,consumed_at,csr_fingerprint,csr_der,
delivery_public_key,trust_generation,expires_at,phase)
SELECT org_id,$2,id,'{workload}',sha256('surface-enrollment'),now(),sha256('surface-csr'),'surface-csr'::bytea,
sha256('surface-delivery'),1,now()+interval '1 hour','Pending' FROM codename.targets WHERE org_id=$1 ORDER BY id LIMIT 1`, s.orgID(), enrollment)
	require(t, err)
	fingerprint := work.Digest(sha256.Sum256([]byte("surface-csr")))
	body, err := plans.CanonicalInput(server.EnrollmentApprovalInput{BaseGeneration: 1, Fingerprint: "sha256:" + fingerprint.String()})
	require(t, err)
	intent := ports.ActionIntent{Action: "approveEnrollment", Digest: sha256.Sum256(body),
		Resource: ports.ScopedResource{Scope: s.refAtOrg(), Resource: work.ResourceRef{ID: enrollment}}}
	result := s.runHumanMutation(t, s.ops["approveEnrollment"], s.token,
		[]string{"--org-id", s.orgID().String(), enrollment.String()}, string(body), s.prove(t, intent), "ok")
	if result.Body.(map[string]any)["phase"] != "Approved" {
		t.Fatal("CLI 등록 승인이 저장되지 않음")
	}
}

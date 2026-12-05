//go:build linux && deploy && integration

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	clientbootstrap "github.com/codename-dev/codename/internal/client/bootstrap"
	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/platform/requestproof"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func (s *fullStack) clientEnvironment(token string) map[string]string {
	return map[string]string{
		"CODENAME_SERVER": s.origin(), "CODENAME_CA_FILE": filepath.Join(s.dir, "api", "ca.pem"),
		"CODENAME_TOKEN": token,
	}
}

func (s *fullStack) reviewCLI(args []string, input string, result any) {
	s.t.Helper()
	var stdout, stderr bytes.Buffer
	env := s.clientEnvironment(s.owner.session)
	options := clientbootstrap.Options{
		ConfigDir: s.t.TempDir(), Stdin: strings.NewReader(input), Stdout: &stdout, Stderr: &stderr,
		Getenv: func(name string) string { return env[name] },
	}
	if code := clientbootstrap.Run(s.ctx, append(args, "-o", "json"), options); code != 0 {
		s.t.Fatalf("CLI %s: exit %d: %s %s", args[0], code, redacted(stdout.Bytes()), redacted(stderr.Bytes()))
	}
	require(s.t, json.Unmarshal(stdout.Bytes(), result))
}

func (s *fullStack) checkFirstOwnerStepUp() {
	t := s.t
	t.Helper()
	var users int
	require(t, s.admin.QueryRow(s.ctx, "SELECT count(*) FROM codename.users WHERE installation_id=$1", s.installation).Scan(&users))
	if users != 1 {
		t.Fatalf("first-admin journey found %d users", users)
	}
	lab := s.startStorage()
	writer := lab.addUser(t, "e2e25-writer", storagePolicy{
		bucket: backupBucket, objects: []string{"s3:PutObject", "s3:GetObject", "s3:DeleteObject"}, list: true,
	})
	var secret server.ChangePlan
	s.reviewCLI([]string{"secret", "set", "E2E25_BACKUP", "--org-id", s.org, "--purpose", "backup",
		"--base-generation", "0", "--from-stdin", "--dry-run"}, credentialValue(t, writer), &secret)
	proof := s.applyFirstOwnerPlan(secret, "")

	var version string
	require(t, s.admin.QueryRow(s.ctx, `SELECT id::text FROM codename.secret_versions
WHERE org_id=$1 AND secret_id=$2 AND purpose='backup' AND revoked_at IS NULL`, s.org, secret.Spec.SubjectRef.Uid).Scan(&version))
	name := fresh("e2e25-destination")
	var destination server.ChangePlan
	decode(t, s.plan(t, "/api/v1/backup-destinations/plan", destinationPlan(name, lab.endpoint(), ownPrefix, version)),
		http.StatusCreated, "review the first administrator's backup destination", &destination)
	s.applyFirstOwnerPlan(destination, proof)
	var saved server.BackupDestinationSummary
	path := "/api/v1/backup-destinations/" + s.named("/api/v1/backup-destinations", name)
	decode(t, s.api.call(t, http.MethodGet, path, s.owner.session, nil, nil), http.StatusOK, "read applied backup destination", &saved)
	if string(saved.Name) != name || saved.Bucket != backupBucket {
		t.Fatal("step-up did not persist the reviewed destination")
	}
	t.Log("첫 관리자 한 명이 새 설치에서 CLI secret set 계획과 백업 목적지 계획의 step-up을 각각 완료")
}

func (s *fullStack) applyFirstOwnerPlan(plan server.ChangePlan, consumedProof string) string {
	t := s.t
	t.Helper()
	if plan.Status == nil || plan.Status.Phase != "Ready" || len(plan.Status.RequiredApprovals) != 0 {
		t.Fatal("the human plan is not ready for step-up")
	}
	path := "/api/v1/change-plans/" + plan.Metadata.Uid.String() + "/apply"
	apply := func(proof, confirmation string) apiReply {
		headers := idempotent()
		headers["If-Match"] = strconv.Quote(plan.Status.Digest)
		if proof != "" {
			headers["Codename-Step-Up"] = proof
		}
		if confirmation != "" {
			headers["Codename-Confirmation"] = confirmation
		}
		return s.api.call(t, http.MethodPost, path, s.owner.session, server.ApplyInput{}, headers)
	}
	denied := func(reply apiReply, code string) {
		t.Helper()
		decode(t, reply, http.StatusForbidden, "reject unbound first-administrator plan apply", nil)
		if reply.code != code {
			t.Fatalf("apply refusal = %s, want %s", reply.code, code)
		}
	}
	denied(apply("", ""), "E-AUTH-003")
	if consumedProof != "" {
		denied(apply(consumedProof, ""), "E-AUTH-003")
	}
	denied(apply("", "cdn_cf_"+strings.Repeat("A", 43)), "E-APPROVAL-002")

	digest, err := requestproof.ApplyDigest(plan.Status.Digest, "")
	require(t, err)
	intent := map[string]string{"operation": "applyChangePlan", "orgRef": s.org, "targetRef": plan.Spec.SubjectRef.Uid.String()}
	wrong := digest
	wrong[0] ^= 1
	intent["requestDigest"] = "sha256:" + wrong.String()
	denied(apply(s.prove(intent), ""), "E-AUTH-003")
	intent["requestDigest"] = "sha256:" + digest.String()
	proof := s.prove(intent)
	var operation server.Operation
	decode(t, apply(proof, ""), http.StatusAccepted, "apply first-administrator plan with exact digest", &operation)
	s.succeeded("first-administrator plan", operation.Metadata.Uid.String())
	decode(t, apply(proof, ""), http.StatusConflict, "reject reapplying the consumed plan with a new key", nil)
	var approved, operations int
	require(t, s.admin.QueryRow(s.ctx, `SELECT
(SELECT count(*) FROM codename.approvals WHERE org_id=$1 AND plan_id=$2),
(SELECT count(*) FROM codename.operations WHERE org_id=$1 AND plan_id=$2)`,
		s.org, plan.Metadata.Uid).Scan(&approved, &operations))
	if approved != 0 || operations != 1 {
		t.Fatalf("human plan recorded %d approvals and %d operations", approved, operations)
	}
	return proof
}

type unexpectedDeploymentIssuer struct{ t *testing.T }

func (i unexpectedDeploymentIssuer) IssueDeploymentStep(context.Context, bootstrap.ApprovedDeploymentStep) error {
	i.t.Fatal("a higher-risk effect was issued before human review")
	return nil
}

func (s *fullStack) checkHeldOperationMCP(tenant *deployTenant, project, environment, revision, token string) {
	t := s.t
	t.Helper()
	// Give the production dispatch function exclusive ownership of this queued fixture operation.
	dsn := s.docker("exec", s.container("worker"), "cat", roleDSNFile("worker"))
	defer clear(dsn)
	s.docker("stop", "--timeout", "10", s.container("worker"))
	var application server.Application
	decode(t, s.api.call(t, http.MethodGet, tenant.appPath(), s.owner.session, nil, nil), http.StatusOK,
		"read application generation after the AI deployment was accepted", &application)
	plan := s.plan(t, tenant.appPath()+"/releases/plan", map[string]any{
		"baseGeneration": application.Metadata.Generation, "revisionRef": revision,
	})
	var original server.Operation
	decode(t, s.apply(t, plan), http.StatusAccepted, "queue deployment for live risk review", &original)
	worker, err := postgres.OpenWorker(s.ctx, strings.TrimSpace(string(dsn)), s.installation, 4, time.Second)
	require(t, err)
	defer worker.Close()
	system, err := model.NewSubject(model.SubjectID(newWorkID(t)), model.SubjectSystem)
	require(t, err)
	ref := model.ScopeRef{
		InstallationID: s.installation, OrganizationID: parseID(t, s.org), ProjectID: parseID(t, project),
		EnvironmentID: parseID(t, environment),
	}
	dispatch := bootstrap.DeploymentDispatch(worker, system, func(context.Context, ports.DispatchNotice) (*bootstrap.DeploymentEffect, error) {
		return &bootstrap.DeploymentEffect{Scope: ref, Stage: deploy.Shift, Digest: work.Digest{25},
			Evaluate: func(_ context.Context, _ ports.TenantTx, approved deploy.RatedStep) (deploy.Step, deploy.Vector, deploy.Vector, error) {
				current := approved.Step
				current.MayLoseData = true
				return current, deploy.Vector{}, deploy.Vector{}, nil
			},
		}, nil
	}, unexpectedDeploymentIssuer{t}, nil)
	id := original.Metadata.Uid.String()
	require(t, dispatch(s.ctx, ports.DispatchNotice{
		DispatchRef: ports.DispatchRef{OrganizationID: ref.OrganizationID}, OperationID: model.OperationID(original.Metadata.Uid),
		Step: 1, TrustGeneration: 1,
	}))
	path := "/api/v1/operations/" + id
	decode(t, s.api.call(t, http.MethodGet, path, s.owner.session, nil, nil), http.StatusOK, "read worker's persisted hold", &original)
	if original.Status == nil || original.Status.Phase != "Held" || original.Status.Reason == nil ||
		*original.Status.Reason != server.OperationStatusReasonRiskEscalated {
		t.Fatal("worker did not persist Held(risk-escalated)")
	}
	reply := s.plan(t, path+"/resolve-held/plan", map[string]any{
		"baseGeneration": original.Metadata.Generation, "resolution": "retry", "reason": "review stateful replacement",
	})
	var person server.ChangePlan
	decode(t, reply, http.StatusCreated, "review the human resolution plan", &person)
	var shown json.RawMessage
	personID := person.Metadata.Uid.String()
	s.reviewCLI([]string{"plan", "show", personID}, "", &shown)
	var left, right any
	require(t, json.Unmarshal(reply.body, &left))
	require(t, json.Unmarshal(shown, &right))
	if !reflect.DeepEqual(left, right) || person.Status == nil || person.Status.Risk != server.RiskDestructive {
		t.Fatal("the release CLI did not preserve the human resolution plan")
	}
	var review struct {
		Status struct{ Diff json.RawMessage } `json:"status"`
	}
	require(t, json.Unmarshal(reply.body, &review))
	const diff = `[{"path":"/step-risk","change":"replace",
		"before":{"text":"change","source":"deployment-review","untrusted":true,"truncated":false},
		"after":{"text":"destructive","source":"deployment-review","untrusted":true,"truncated":false}},
		{"path":"/held-evidence","change":"add",
		"after":{"text":"미결 서명 의도 없음. 다시 평가한 위험 등급의 인가와 적용 MFA가 필요합니다.","source":"deployment-review","untrusted":true,"truncated":false}}]`
	require(t, json.Unmarshal(review.Status.Diff, &left))
	require(t, json.Unmarshal([]byte(diff), &right))
	if !reflect.DeepEqual(left, right) {
		t.Fatal("the held plan did not preserve the risk change, held evidence, and their text metadata")
	}
	s.checkReadOnlyMCP(token, id, personID)
	t.Log("실제 Worker 디스패치와 DB에서 Held(risk-escalated), REST·CLI 사람 계획과 MCP 조회 경계 확인")
}

func (s *fullStack) checkReadOnlyMCP(token, original, person string) {
	t := s.t
	t.Helper()
	env := s.clientEnvironment(token)
	ctx, cancel := context.WithTimeout(s.ctx, 30*time.Second)
	defer cancel()
	command, err := execargv.ProductFixtureReadOnlyMCP(ctx, s.binary("codename"), []string{
		"CODENAME_SERVER=" + env["CODENAME_SERVER"], "CODENAME_CA_FILE=" + env["CODENAME_CA_FILE"],
		"CODENAME_TOKEN=" + env["CODENAME_TOKEN"], "XDG_CONFIG_HOME=" + t.TempDir(),
	})
	require(t, err)
	session, err := mcp.NewClient(&mcp.Implementation{Name: "e2e-25", Version: "1"}, nil).Connect(ctx, &mcp.CommandTransport{Command: command}, nil)
	require(t, err)
	defer func() { require(t, session.Close()) }()
	list, err := session.ListTools(ctx, nil)
	require(t, err)
	if len(list.Tools) == 0 || list.NextCursor != "" {
		t.Fatal("missing or incomplete read-only MCP catalog")
	}
	for _, tool := range list.Tools {
		if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint {
			t.Fatalf("write tool in the alpha read-only catalog: %s", tool.Name)
		}
	}
	read := func(tool, field, id string) *mcp.CallToolResult {
		t.Helper()
		result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: map[string]string{field: id}})
		require(t, err)
		return result
	}
	observed := read("operation_show", "operationId", original)
	output, err := json.Marshal(observed.StructuredContent)
	require(t, err)
	var operation server.Operation
	require(t, json.Unmarshal(output, &operation))
	if observed.IsError || operation.Metadata.Uid.String() != original || operation.Status == nil || operation.Status.Phase != "Held" ||
		operation.Status.Reason == nil || *operation.Status.Reason != server.OperationStatusReasonRiskEscalated {
		t.Fatal("read-only MCP did not return the held operation")
	}
	refused := read("plan_show", "planId", person)
	output, err = json.Marshal(refused.StructuredContent)
	require(t, err)
	var problem server.Problem
	require(t, json.Unmarshal(output, &problem))
	if !refused.IsError || problem.Code != "E-RES-001" || bytes.Contains(output, []byte(person)) {
		t.Fatalf("read-only MCP human plan access: %s", problem.Code)
	}
}

//go:build linux && deploy && integration

package e2e

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
)

func TestE2E25DisablesStartedAIDeployment(t *testing.T) {
	var provider ch17Provider
	s := startFullStack(t, prepareDeployStack, provider.prepare)
	if !t.Run("FirstAdministratorStepUp", func(t *testing.T) { s.in(t).checkFirstOwnerStepUp() }) {
		return
	}
	provider.mode(t, "tunnel")
	credential := provider.registerCredential(t)
	account, connected := provider.connect(t, "e2e25-provider", credential)
	provider.requireReady(t, account, provider.waitOperation(t, connected))
	prepareTreatment := s.prepareProviderControls(&provider, work.ID(provider.account(t, account).Metadata.Uid))
	tenant := prepareDeployTenant(t, s, "e2e/workload")
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require(t, err)
	defer clear(private)
	s.configureDeployIntake(t, []deployRegistryTrust{{parseID(t, s.org), tenant.registry, 1, public}})
	layout, digest := s.deployImage(t)
	tenant.deploy(t, s.daemons()[0], layout, digest, private)

	var project, environment, revision, release string
	require(t, s.admin.QueryRow(s.ctx, `
SELECT project_id::text, environment_id::text, active_revision_id::text, id::text
FROM codename.releases
WHERE org_id=$1 AND application_id=$2 AND phase='Ready'`, s.org, tenant.application).Scan(&project, &environment, &revision, &release))
	var controlSignatures int
	require(t, s.admin.QueryRow(s.ctx, `
SELECT count(*) FROM codename.signed_envelopes
WHERE org_id=$1 AND operation_id=$2 AND key_id=$3`, s.org, release, stackSigningKey).Scan(&controlSignatures))
	if controlSignatures == 0 {
		t.Fatal("the human deployment did not exercise the product signer")
	}
	token := s.ownerToken(map[string]any{"kind": "ai", "projectRef": project, "scopes": aiScopes, "toolsets": aiToolsets,
		"risk": "change", "ipAllowlist": []string{"127.0.0.0/8"}, "ttlSeconds": tokenTTL})

	var organization server.Organization
	decode(t, s.api.call(t, http.MethodGet, tenant.orgPath(), s.owner.session, nil, nil), http.StatusOK, "read the organization", &organization)
	base, err := strconv.Atoi(strings.TrimPrefix(organization.Metadata.ResourceVersion, "rv-"))
	require(t, err)

	// Keep the existing authenticated gateway session, but withhold the agent's receipts for the AI deployment.
	node := tenant.node
	process := node.session.process
	paused := false
	t.Cleanup(func() {
		if paused && node.session.running() {
			require(t, process.Signal(testkit.ResumeSignal))
		}
	})
	plan, reviewed := s.runtimeAIPlan(tenant, project, environment, revision, token)
	require(t, process.Signal(testkit.PauseSignal))
	paused = true
	controlStarted := time.Now()
	controlOperation := s.applyRuntimeAIPlan(plan, reviewed, token)
	s.wait("an AI signature on the paused-agent control deployment", "signer", func() bool {
		var control int
		require(t, s.admin.QueryRow(s.ctx, `
SELECT count(*) FROM codename.signed_envelopes e
JOIN codename.operations o ON (o.org_id,o.id)=(e.org_id,e.operation_id)
JOIN codename.api_tokens token ON (token.org_id,token.id)=(o.org_id,o.actor_id)
WHERE o.org_id=$1 AND o.id=$2 AND o.plan_id=$3 AND token.kind='ai'`,
			s.org, controlOperation.Metadata.Uid, reviewed.Metadata.Uid).Scan(&control))
		return control > 0
	})
	if time.Since(controlStarted) > time.Minute {
		t.Fatal("the AI positive control did not sign within the 60-second comparison window")
	}
	t.Log("중지하지 않은 AI 배포의 봉투 서명을 에이전트 일시정지 상태에서 관측")
	require(t, process.Signal(testkit.ResumeSignal))
	paused = false
	s.succeeded("the AI control deployment", controlOperation.Metadata.Uid.String())

	engine := node.engineState(t)
	if !t.Run("UnsignedBeforeDisable", func(t *testing.T) {
		s.in(t).checkUnsignedAIDeployment(tenant, project, environment, revision, token, base)
	}) {
		return
	}
	treatment := prepareTreatment()
	plan, reviewed = s.runtimeAIPlan(tenant, project, environment, revision, token)
	require(t, process.Signal(testkit.PauseSignal))
	paused = true
	operation := s.applyRuntimeAIPlan(plan, reviewed, token)
	op := operation.Metadata.Uid.String()

	s.waitForAIIntent(op, node.agent, work.ID(reviewed.Metadata.Uid), true)

	s.stopProviderWorker()
	tunnel := s.applyRuntimeAIPlan(treatment.reply, treatment.plan, treatment.token)
	acceptedAt := s.disableRuntimeAI(tenant.orgPath(), base)
	s.restartRole("worker")
	var cancelling bool
	require(t, s.admin.QueryRow(s.ctx, `
SELECT cancellation_reason='ai-disabled' AND EXISTS (
    SELECT FROM codename.observation_stream_entries
    WHERE org_id=$1 AND operation_id=$2 AND phase='Cancelling'
) FROM codename.operations WHERE org_id=$1 AND id=$2`, s.org, op).Scan(&cancelling))
	if !cancelling {
		t.Fatal("the started AI deployment did not enter Cancelling on disable")
	}
	t.Log("중지 수락 뒤 작업 이력에서 Cancelling(ai-disabled) 확인")

	const phase, reason = "Held", "result-unknown"
	s.requireAICancellation(op, phase, reason, false, true)

	timer := time.NewTimer(time.Until(acceptedAt.Add(time.Minute)))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-s.ctx.Done():
		t.Fatal(s.ctx.Err())
	}
	// Let the node read from the gateway again after any pre-disable envelope has expired.
	require(t, process.Signal(testkit.ResumeSignal))
	paused = false
	node.session.until(t, "a renewed gateway session after AI disable", func() bool {
		var live bool
		require(t, s.admin.QueryRow(s.ctx, `
SELECT EXISTS (SELECT FROM codename.agent_progress_checkpoints p
JOIN codename.operations o ON o.org_id=p.org_id
WHERE p.org_id=$1 AND p.agent_id=$2 AND o.id=$3
  AND p.session_heartbeat_at >= o.cancel_requested_at + interval '60 seconds'
  AND p.session_live_until > clock_timestamp())`, s.org, node.agent.String(), op).Scan(&live))
		return live
	})

	var newIntents, newSignatures, terminalReceipts int
	require(t, s.admin.QueryRow(s.ctx, `
SELECT
  (SELECT count(*) FROM codename.step_signing_intents i
   JOIN codename.operations ai ON (ai.org_id,ai.id)=(i.org_id,i.operation_id)
   JOIN codename.api_tokens tok ON (tok.org_id,tok.id)=(ai.org_id,ai.actor_id)
   WHERE i.org_id=o.org_id AND tok.kind='ai' AND i.issued_at >= o.cancel_requested_at),
  (SELECT count(*) FROM codename.signed_envelopes e
   JOIN codename.operations ai ON (ai.org_id,ai.id)=(e.org_id,e.operation_id)
   JOIN codename.api_tokens tok ON (tok.org_id,tok.id)=(ai.org_id,ai.actor_id)
   WHERE e.org_id=o.org_id AND tok.kind='ai' AND e.signed_at >= o.cancel_requested_at),
  (SELECT count(*) FROM codename.work_receipts r
   WHERE (r.org_id,r.operation_id)=(o.org_id,o.id) AND r.phase IN ('Completed','Rejected','ResultUnknown'))
FROM codename.operations o WHERE o.org_id=$1 AND o.id=$2`, s.org, op).Scan(&newIntents, &newSignatures, &terminalReceipts))
	if newIntents != 0 || newSignatures != 0 || terminalReceipts != 0 {
		t.Fatalf("after disable: %d new signing intents, %d new signatures, %d terminal receipts",
			newIntents, newSignatures, terminalReceipts)
	}
	decode(t, s.api.call(t, http.MethodGet, "/api/v1/operations/"+op, token, nil, nil), http.StatusOK, "read the settled AI deployment", &operation)
	if operation.Status == nil || string(operation.Status.Phase) != phase ||
		operation.Status.Reason == nil || string(*operation.Status.Reason) != reason {
		t.Fatalf("unexpected AI deployment status after cancellation: %+v", operation.Status)
	}
	t.Run("ProviderWriteDisable", func(t *testing.T) {
		s.in(t).checkDisabledProvider(&provider, tunnel, acceptedAt, credential)
	})
	// The risk-review fixture queues a new operation on this application.
	_, err = s.admin.Exec(s.ctx, `UPDATE codename.operations SET phase='Cancelled', reason=NULL, finished_at=clock_timestamp()
WHERE (org_id,id)=($1,$2) AND phase='Held'`, s.org, op)
	require(t, err)
	t.Run("PersistedRiskEscalationMCP", func(t *testing.T) {
		s.in(t).checkHeldOperationMCP(tenant, project, environment, revision, token)
	})
	if !slices.Equal(engine, node.engineState(t)) {
		t.Fatal("the stopped AI deployment changed the node's Docker resources")
	}
	if leaks := s.leakedCanaries(t); len(leaks) != 0 {
		t.Errorf("credential exposure detected: %v", leaks)
	}
	t.Logf("중지 수락 %s 뒤 조직 전체 AI 신규 서명 의도 및 서명 0건, 대상 작업 종료 영수증 0건, 노드 Docker 자원 불변",
		time.Since(acceptedAt).Round(time.Second))
}

func (s *fullStack) checkUnsignedAIDeployment(tenant *deployTenant, project, environment, revision, token string, base int) {
	t := s.t
	t.Helper()
	plan, reviewed := s.runtimeAIPlan(tenant, project, environment, revision, token)
	resumeSigner := s.pauseRole("signer")
	operation := s.applyRuntimeAIPlan(plan, reviewed, token)
	op := operation.Metadata.Uid.String()
	s.waitForAIIntent(op, tenant.node.agent, work.ID(reviewed.Metadata.Uid), false)
	s.disableRuntimeAI(tenant.orgPath(), base)
	s.requireAICancellation(op, "Cancelled", "", true, false)
	resumeSigner()

	body := server.BaseGeneration{BaseGeneration: base}
	proof := s.stepUp(t, "enableAI", parseID(t, s.org), requestDigest(t, body))
	var enabled server.AIDisabled
	decode(t, s.api.call(t, http.MethodPost, tenant.orgPath()+"/ai/enable", s.owner.session, body, idempotentWith(proof)),
		http.StatusOK, "re-enable AI writes for the signed deployment", &enabled)
	if enabled.Disabled || enabled.PolicyGeneration != int64(base) {
		t.Fatalf("unexpected AI enable response: %+v", enabled)
	}
}

func (s *fullStack) waitForAIIntent(op string, agent, plan work.ID, signed bool) {
	t := s.t
	t.Helper()
	var intents, signedAtStart int
	s.wait("a leased AI deployment step and its signing intent", "worker", func() bool {
		require(t, s.admin.QueryRow(s.ctx, `
SELECT count(*), count(e.sequence_no) FROM codename.step_signing_intents i
JOIN codename.operation_steps s USING (org_id, operation_id, step_no)
JOIN codename.operations o ON (o.org_id,o.id)=(s.org_id,s.operation_id)
JOIN codename.api_tokens tok ON (tok.org_id,tok.id)=(o.org_id,o.actor_id)
LEFT JOIN codename.signed_envelopes e ON (e.org_id,e.operation_id,e.step_no,e.sequence_no)=(i.org_id,i.operation_id,i.step_no,i.sequence_no)
WHERE i.org_id=$1 AND i.operation_id=$2 AND i.agent_id=$3 AND i.attempt=s.attempt AND i.lease_fence=s.lease_fence
  AND s.lease_expires_at > clock_timestamp() AND s.completed_at IS NULL
  AND tok.kind='ai' AND o.plan_id=$4 AND o.finished_at IS NULL AND o.cancel_requested_at IS NULL`,
			s.org, op, agent, plan).Scan(&intents, &signedAtStart))
		return intents > 0 && (!signed || signedAtStart > 0)
	})
	if !signed && signedAtStart != 0 {
		t.Fatalf("the paused signer issued %d envelopes", signedAtStart)
	}
	t.Logf("작업 %s의 유효 리스에서 서명 의도 %d건과 서명 봉투 %d건 관측", op, intents, signedAtStart)
}

func (s *fullStack) disableRuntimeAI(org string, base int) time.Time {
	t := s.t
	t.Helper()
	var disabled server.AIDisabled
	reply := s.api.call(t, http.MethodPost, org+"/ai/disable", s.owner.session,
		server.BaseGeneration{BaseGeneration: base}, idempotent())
	acceptedAt := time.Now()
	decode(t, reply, http.StatusOK, "disable AI writes", &disabled)
	if !disabled.Disabled || disabled.PolicyGeneration != int64(base) {
		t.Fatalf("unexpected AI disable response: %+v", disabled)
	}
	return acceptedAt
}

func (s *fullStack) requireAICancellation(op, wantPhase, wantReason string, wantFinished, wantSigned bool) {
	t := s.t
	t.Helper()
	var phase, reason string
	var finished, signed bool
	s.wait("the cancellation worker's audited settlement", "worker", func() bool {
		var audited bool
		require(t, s.admin.QueryRow(s.ctx, `
SELECT o.phase::text, coalesce(o.reason,''), o.finished_at IS NOT NULL,
    EXISTS (SELECT FROM codename.audit_events a
        WHERE (a.org_id,a.operation_id)=(o.org_id,o.id) AND a.action='operation.cancel'
          AND a.safe_fields->>'phase'=o.phase::text
          AND a.safe_fields->>'reason' IS NOT DISTINCT FROM o.reason),
    EXISTS (SELECT FROM codename.signed_envelopes e
        WHERE (e.org_id,e.operation_id)=(o.org_id,o.id))
FROM codename.operations o WHERE (o.org_id,o.id)=($1,$2)`, s.org, op).Scan(&phase, &reason, &finished, &audited, &signed))
		return audited && (finished || phase == "Held")
	})
	t.Logf("AI 중지 정산 분기 phase=%s reason=%q finished=%t signed=%t", phase, reason, finished, signed)
	if phase != wantPhase || reason != wantReason || finished != wantFinished || signed != wantSigned {
		t.Fatalf("AI cancellation settled as (%s, %q, finished=%t, signed=%t), want (%s, %q, finished=%t, signed=%t)",
			phase, reason, finished, signed, wantPhase, wantReason, wantFinished, wantSigned)
	}
}

func (s *fullStack) runtimeAIPlan(tenant *deployTenant, project, environment, revision, token string) (apiReply, server.ChangePlan) {
	s.t.Helper()
	var application server.Application
	decode(s.t, s.api.call(s.t, http.MethodGet, tenant.appPath(), s.owner.session, nil, nil), http.StatusOK,
		"read the application generation", &application)
	body := map[string]any{"baseGeneration": application.Metadata.Generation, "revisionRef": revision}
	plan := s.api.call(s.t, http.MethodPost, tenant.appPath()+"/releases/plan", token, body, idempotent())
	var reviewed server.ChangePlan
	decode(s.t, plan, http.StatusCreated, "plan the AI deployment", &reviewed)
	if reviewed.Status == nil || reviewed.Status.Phase != "AwaitingApproval" {
		s.t.Fatalf("the protected environment did not require human approval: %+v", reviewed.Status)
	}
	s.approveRuntimeAIPlan(tenant.orgPath(), project, environment, reviewed, plan.etag)
	return plan, reviewed
}

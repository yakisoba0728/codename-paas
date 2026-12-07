//go:build linux && deploy && integration

package e2e

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/requestproof"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
)

func newRoleDeploy(t *testing.T, s *fullStack, tenants ...*deployTenant) ed25519.PrivateKey {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require(t, err)
	t.Cleanup(func() { clear(private) })
	keys := make([]deployRegistryTrust, 0, len(tenants))
	for _, tenant := range tenants {
		keys = append(keys, deployRegistryTrust{parseID(t, tenant.stack.org), tenant.registry, 1, public})
	}
	s.configureDeployIntake(t, keys)
	for _, tenant := range tenants {
		tenant.stack.api = s.api
		tenant.owner.api = s.api
	}
	return private
}

func (r *deployTenant) runningOn(t *testing.T, node *stackNode) []container.Summary {
	t.Helper()
	engine, err := node.daemon.NewClient()
	require(t, err)
	defer func() { require(t, engine.Close()) }()
	list, err := engine.ContainerList(t.Context(), client.ContainerListOptions{
		Filters: client.Filters{}.Add("label", "codename.example/application="+r.application).Add("status", "running"),
	})
	require(t, err)
	return slices.DeleteFunc(list.Items, func(item container.Summary) bool {
		return item.Labels["codename.example/uplink-resource"] != ""
	})
}

func (r *deployTenant) assertRunningDigest(t *testing.T, digest string) {
	t.Helper()
	rows := r.runningOn(t, r.node)
	if len(rows) != 1 {
		t.Fatalf("expected one running workload at %s, found %d", digest, len(rows))
	}
	engine, err := r.node.daemon.NewClient()
	require(t, err)
	defer func() { require(t, engine.Close()) }()
	origin := cmp.Or(r.registryEndpoint, r.stack.registryOrigin())
	ref := strings.TrimPrefix(origin, "https://") + "/" + r.repository + "@" + digest
	image, err := engine.ImageInspect(t.Context(), ref)
	require(t, err)
	if rows[0].ImageID != image.ID || rows[0].Labels["codename.example/digest"] != strings.TrimPrefix(digest, "sha256:") {
		t.Fatalf("expected one running workload at %s, found image %s with digest label %q", digest, rows[0].ImageID,
			rows[0].Labels["codename.example/digest"])
	}
}

func TestE2E10(t *testing.T) {
	s := startFullStack(t, prepareDeployStack)
	r := prepareDeployTenant(t, s, "e2e/role-secret")
	key := newRoleDeploy(t, s, r)
	layout, digest := s.deployImage(t)
	daemon := s.daemons()[0]
	r.publishImage(t, layout, digest, "workload", key)
	r.connectRegistry(t, daemon)
	r.node = s.enrollNode(t, "runtime-secret-node", daemon)
	r.declareApp(t, r.node)
	r.submitArtifact(t, digest)
	require(t, s.admin.QueryRow(s.ctx, `SELECT id::text FROM codename.placements
WHERE org_id=$1 AND application_id=$2 AND name='default'`, s.org, r.application).Scan(&r.placement))

	const env = "RUNTIME_TEST_TOKEN"
	var secretRef string
	var priorContainer, priorRevision string
	for i, mode := range []server.SecretBindingPlanDelivery{"file", "compat"} {
		canary := rand.Text()
		s.canary(fmt.Sprintf("runtime secret v%d", i+1), []byte(canary))
		op := s.planApply(t, r.orgPath()+"/secret-refs/value/plan", map[string]any{
			"key": env, "purpose": "runtime", "value": canary, "baseGeneration": i,
		})
		s.waitProductOperation(t, op.Metadata.Uid, server.OperationPhaseSucceeded)
		require(t, s.admin.QueryRow(s.ctx, `SELECT id::text FROM codename.secret_refs WHERE org_id=$1 AND secret_key=$2`, s.org, env).Scan(&secretRef))
		bind := s.planApply(t, r.orgPath()+"/secret-refs/"+secretRef+"/bind/plan", server.SecretBindingPlan{
			ApplicationRef: server.UID(parseID(t, r.application)), BaseGeneration: r.appGeneration(t), Key: env,
			Delivery: mode, Service: "web", Version: i + 1,
		})
		s.waitProductOperation(t, bind.Metadata.Uid, server.OperationPhaseSucceeded)
		op = r.releaseImage(t, digest)
		s.waitProductOperation(t, op.Metadata.Uid, server.OperationPhaseSucceeded)
		r.checkRuntimeDeliveryOrder(t, op.Metadata.Uid, env, secretRef, i+1, mode == "compat")
		container, revision := r.checkRuntimeSecret(t, env, canary, string(mode))
		r.checkSecretRevisionReplaced(t, priorContainer, priorRevision, revision)
		priorContainer, priorRevision = container, revision
	}

	secretPath := r.orgPath() + "/secret-refs/" + secretRef
	var meta server.SecretRef
	decode(t, r.owner.get(t, "read rotated metadata", secretPath), http.StatusOK, "rotated secret", &meta)
	op := s.planApply(t, secretPath+"/revoke/plan", map[string]any{"baseGeneration": meta.Metadata.Generation})
	s.waitProductOperation(t, op.Metadata.Uid, server.OperationPhaseSucceeded)
	var afterRevoke server.SecretRef
	decode(t, r.owner.get(t, "read revoked metadata", secretPath), http.StatusOK, "revoked secret", &afterRevoke)
	if afterRevoke.Status == nil || afterRevoke.Status.Version != nil {
		t.Fatal("revoked secret still has a current usable version")
	}
	var revoked int
	require(t, s.admin.QueryRow(s.ctx, `SELECT count(*) FROM codename.secret_versions WHERE org_id=$1 AND secret_id=$2 AND revoked_at IS NOT NULL`,
		s.org, secretRef).Scan(&revoked))
	if revoked != 2 {
		t.Fatalf("revoked runtime versions=%d, want both staged values revoked", revoked)
	}
	// Reset the desired binding through the same declaration surface used to manage the app.
	s.applyDeclarationGeneration(t, r.environment, "Application", "deploy-app", r.appSpec(), r.appGeneration(t))
	op = r.releaseImage(t, digest)
	s.waitProductOperation(t, op.Metadata.Uid, server.OperationPhaseSucceeded)
	_, revision := r.checkRuntimeSecret(t, env, "", "")
	r.checkSecretRevisionReplaced(t, priorContainer, priorRevision, revision)
	op = s.planApply(t, r.appPath()+"/restart/plan", map[string]any{"baseGeneration": r.appGeneration(t), "placementRef": r.placement})
	s.waitProductOperation(t, op.Metadata.Uid, server.OperationPhaseSucceeded)
	_, restarted := r.checkRuntimeSecret(t, env, "", "")
	if revision != restarted {
		t.Fatal("재시작이 폐기 뒤 리비전을 바꿨습니다")
	}
	r.upgradeRuntimeSecretAgent(t)
	_, upgraded := r.checkRuntimeSecret(t, env, "", "")
	if upgraded != revision {
		t.Fatal("에이전트 업그레이드가 실행 중인 앱 리비전을 바꿨습니다")
	}
	for _, path := range []string{r.appPath(), r.appPath() + "/logs", r.environment + "/spec/export", r.orgPath() + "/secret-refs"} {
		reply := r.owner.get(t, "scan the released surface for runtime canaries", path)
		decode(t, reply, http.StatusOK, "secret redaction control", nil)
		if leaks := s.leaksIn("API response", reply.body); len(leaks) != 0 {
			t.Fatalf("secret canaries appeared on %v", leaks)
		}
	}
	assertRoleCanaries(t, s)
	r.checkRuntimeReceiptCanaries(t)
}

func (r *deployTenant) checkRuntimeSecret(t *testing.T, key, value, mode string) (id, revision string) {
	t.Helper()
	rows := r.runningOn(t, r.node)
	if len(rows) != 1 {
		t.Fatalf("expected one running Docker workload, found %d", len(rows))
	}
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(value)))
	if value == "" {
		digest = "absent"
	}
	out, err := r.node.daemon.Docker(t.Context(), "exec", "-e", "CN_E2E_SECRET_PROBE_NAME="+key,
		"-e", "CN_E2E_SECRET_PROBE_RESULT="+digest, "-e", "CN_E2E_SECRET_PROBE_MODE="+mode,
		rows[0].ID, "/responder", "-test.run=^TestInspectWorkloadSecret$")
	if err != nil {
		t.Fatalf("runtime secret probe: %s: %s", redacted(err.Error()), redacted(out))
	}
	inspect, err := r.node.daemon.Docker(t.Context(), "inspect", rows[0].ID)
	require(t, err)
	logs, err := r.node.daemon.Docker(t.Context(), "logs", rows[0].ID)
	require(t, err)
	leaks := append(r.stack.leaksIn("Docker inspect", []byte(inspect)), r.stack.leaksIn("workload logs", []byte(logs))...)
	if len(leaks) != 0 {
		t.Fatalf("secret canaries appeared on %v", leaks)
	}
	return rows[0].ID, rows[0].Labels["codename.example/revision"]
}

func (r *deployTenant) checkSecretRevisionReplaced(t *testing.T, oldContainer, oldRevision, current string) {
	t.Helper()
	if current == "" || current == oldRevision {
		t.Fatal("시크릿 변경 뒤 새 리비전이 실행되지 않았습니다")
	}
	if oldContainer != "" {
		out, err := r.node.daemon.Docker(t.Context(), "inspect", oldContainer)
		if err == nil || !strings.Contains(strings.ToLower(out+" "+err.Error()), "no such") {
			t.Fatal("교체 전 컨테이너가 제거되지 않았습니다")
		}
	}
}

func (r *deployTenant) checkRuntimeDeliveryOrder(t *testing.T, operation server.UID, name, secret string, number int, compat bool) {
	t.Helper()
	var deliver, ensure int32
	var input []byte
	var version string
	var deliveredBeforeEnsure bool
	require(t, r.stack.admin.QueryRow(t.Context(), `
SELECT d.step_no,e.step_no,e.canonical_input,d.delivery_secret_version_id::text,wr.committed_at<=signed.signed_at
FROM codename.step_signing_intents d
JOIN codename.secret_versions v ON (v.org_id,v.id)=(d.org_id,d.delivery_secret_version_id)
JOIN codename.work_receipts wr ON (wr.org_id,wr.operation_id,wr.step_no,wr.sequence_no)=(d.org_id,d.operation_id,d.step_no,d.sequence_no)
JOIN codename.step_signing_intents e ON (e.org_id,e.operation_id,e.target_id,e.agent_id)=(d.org_id,d.operation_id,d.target_id,d.agent_id)
JOIN codename.signed_envelopes signed ON (signed.org_id,signed.operation_id,signed.step_no,signed.sequence_no)=(e.org_id,e.operation_id,e.step_no,e.sequence_no)
JOIN codename.work_receipts applied ON (applied.org_id,applied.operation_id,applied.step_no,applied.sequence_no)=(e.org_id,e.operation_id,e.step_no,e.sequence_no)
WHERE d.org_id=$1 AND d.operation_id=$2 AND d.authorized_action='DeliverSecret' AND d.delivery_purpose='runtime'
  AND v.secret_id=$3 AND v.version_no=$4 AND wr.phase='Completed' AND wr.result_code IS NULL
  AND e.authorized_action='EnsureRevision' AND applied.phase='Completed' AND applied.result_code IS NULL`,
		r.stack.org, operation.String(), secret, number).Scan(&deliver, &ensure, &input, &version, &deliveredBeforeEnsure))
	consumer, _, ok := work.ParseDockerSecretStep(work.StepNumber(deliver))
	if !ok || consumer != work.StepNumber(ensure) || !deliveredBeforeEnsure {
		t.Fatal("같은 배포에 결속한 전달 영수증 뒤에만 실행 서명이 발급되어야 합니다")
	}
	signed, err := agentwire.DecodeEnvelopeInput(input)
	require(t, err)
	refs := signed.GetEnsureRevision().GetSecrets()
	if len(refs) != 1 || refs[0].GetVersionId() != version || refs[0].GetKey() != name ||
		(refs[0].GetDelivery().String() == "SECRET_DELIVERY_MODE_COMPAT") != compat {
		t.Fatal("실행 서명이 검토한 시크릿 버전과 모드를 포함하지 않습니다")
	}
}

func (r *deployTenant) checkRuntimeReceiptCanaries(t *testing.T) {
	t.Helper()
	for _, raw := range r.stack.credentials() {
		if len(raw) == 0 {
			continue
		}
		var leaks int
		require(t, r.stack.admin.QueryRow(t.Context(), `
SELECT count(*) FROM (
    SELECT canonical_input AS value FROM codename.step_signing_intents WHERE org_id=$1
    UNION ALL SELECT report_signing_bytes FROM codename.work_receipts WHERE org_id=$1
    UNION ALL SELECT convert_to(safe_evidence::text,'UTF8') FROM codename.work_receipts WHERE org_id=$1
    UNION ALL SELECT ciphertext FROM codename.secret_payloads WHERE org_id=$1
    UNION ALL SELECT convert_to(immutable_spec::text,'UTF8') FROM codename.revisions WHERE org_id=$1
) surfaces WHERE position($2::bytea in value)>0`, r.stack.org, raw).Scan(&leaks))
		if leaks != 0 {
			t.Fatal("시크릿 카나리가 저장된 입력, 영수증 또는 암호문에 나타났습니다")
		}
	}
}

func TestE2E15(t *testing.T) {
	s := startFullStack(t, prepareDeployStack)
	victim := s.deployVictim(t)
	own := prepareDeployTenant(t, s, "e2e/role-concurrent")
	other := prepareDeployTenant(t, victim, "e2e/role-independent")
	key := newRoleDeploy(t, s, own, other)
	layout, original := s.deployImage(t)
	nodes := s.daemons()
	own.deploy(t, nodes[0], layout, original, key)
	other.deploy(t, nodes[1], layout, original, key)
	layout, next := s.deployImageVariant(t, "concurrent")
	for _, tenant := range []*deployTenant{own, other} {
		tenant.publishImage(t, layout, next, "concurrent", key)
		tenant.submitArtifact(t, next)
	}

	// 2. The node stops; the next release is accepted and holds the application.
	firstSession := own.node.sessionID(t)
	if firstSession == "" {
		t.Fatal("the workload gateway session did not register its checkpoint")
	}
	own.node.session.stop()
	oldEngine := own.node.engineState(t)
	queued := own.releaseImage(t, next)
	independent := other.releaseImage(t, next)
	hidden(t, s.api.call(t, http.MethodGet, other.appPath(), s.owner.session, nil, nil))
	path := "/api/v1/operations/" + queued.Metadata.Uid.String()
	// Release acceptance advances the application generation after apply returns.
	own.waitReleaseAccepted(t, queued)
	refused(t, own.applyRelease(t, next), http.StatusConflict, "E-RES-002")

	// 3. The cancellation review binds the target's phase and start, so it is planned only after the worker
	// leased the first step. A step signed for the stopped node has no result, so the target is held.
	own.waitOperationStarted(t, queued)
	cancel := s.planApply(t, path+"/cancel/plan", map[string]any{"baseGeneration": queued.Metadata.Generation})
	s.waitProductOperation(t, cancel.Metadata.Uid, server.OperationPhaseSucceeded)
	held := s.waitProductOperation(t, queued.Metadata.Uid, server.OperationPhaseHeld)
	if held.Status.Reason == nil || *held.Status.Reason != server.OperationStatusReasonResultUnknown {
		t.Fatalf("the cancelled operation was held for %v, want result-unknown", held.Status.Reason)
	}
	heldAt := time.Now()

	// 4. While held the application takes no new release and the hold is not cancelled again. The other
	// organization keeps its progress.
	refused(t, own.applyRelease(t, next), http.StatusConflict, "E-RES-002")
	again := s.api.call(t, http.MethodPost, path+"/cancel/plan", s.owner.session,
		map[string]any{"baseGeneration": held.Metadata.Generation}, idempotent())
	refused(t, again, http.StatusConflict, "E-PLAN-003")
	victim.waitProductOperation(t, independent.Metadata.Uid, server.OperationPhaseSucceeded)

	// 5. The node returns with a new session and records its journal head; the hold remains.
	own.node.startWorkload(t)
	own.node.session.until(t, "fresh gateway session after reconnect", func() bool {
		current := own.node.sessionID(t)
		return current != "" && current != firstSession
	})
	own.node.waitJournalHead(t, heldAt)
	held = own.readOperation(t, queued)
	if held.Status == nil || held.Status.Phase != server.OperationPhaseHeld {
		t.Fatal("the reconnect settled the hold without a person's resolution")
	}

	// 6. A person skips the unaccepted step with fresh MFA and the cancellation completes without effect.
	approver := s.seedHuman(t, "e2e-approver@example.test", s.org, "")
	resolve := s.resolveHeldSkip(t, approver, path, held)
	s.waitProductOperation(t, resolve.Metadata.Uid, server.OperationPhaseSucceeded)
	s.waitProductOperation(t, queued.Metadata.Uid, server.OperationPhaseCancelled)
	if !slices.Equal(oldEngine, own.node.engineState(t)) {
		t.Fatal("the cancelled operation changed the disconnected workload engine")
	}

	// 7. The application takes the next release again.
	resumed := own.releaseImage(t, next)
	s.waitProductOperation(t, resumed.Metadata.Uid, server.OperationPhaseSucceeded)
	for _, tenant := range []*deployTenant{own, other} {
		tenant.assertRunningDigest(t, next)
	}
	for _, op := range []server.Operation{queued, resumed} {
		own.assertNoWorkRetry(t, op)
	}

	// 10. The operation stream shows the hold and its end.
	stream := own.owner.get(t, "read own cancelled operation stream", path+"/stream")
	decode(t, stream, http.StatusOK, "cancel stream", nil)
	for _, phase := range []string{"Held", "Cancelled"} {
		if !bytes.Contains(stream.body, []byte(phase)) {
			t.Fatalf("operation stream did not contain the %s phase", phase)
		}
	}
	decode(t, own.owner.get(t, "read own workload logs", own.appPath()+"/logs"), http.StatusOK, "own logs", nil)
	hidden(t, own.owner.get(t, "reject cross-organization workload logs", other.appPath()+"/logs"))
	assertRoleCanaries(t, s)
	// Steps 8 and 9 of the ruling read the workload's own output through the runtime spool and its limit gap.
	t.Skip("여정 전제: Docker 워크로드 로그 수집(판정 e2e15-cancel-logs R-1·R-2) 미구현으로 로그 순서·스풀 상한 단언 미연결")
}

// resolveHeldSkip plans the skip of a held operation as the owner, has another admin approve it with MFA, and applies
// it with the owner's fresh MFA bound to that approval. The plan's own author never approves it.
func (s *fullStack) resolveHeldSkip(t *testing.T, approver ownerAccount, path string, held server.Operation) server.Operation {
	t.Helper()
	reply := s.api.call(t, http.MethodPost, path+"/resolve-held/plan", s.owner.session, map[string]any{
		"baseGeneration": held.Metadata.Generation, "resolution": "skip", "reason": "the stopped node never accepted the step",
	}, idempotent())
	var plan server.ChangePlan
	decode(t, reply, http.StatusCreated, "held resolution plan", &plan)
	if plan.Status == nil || plan.Status.Phase != server.ChangePlanStatusPhaseAwaitingApproval {
		t.Fatalf("the held skip did not wait for a person's approval: %+v", plan.Status)
	}
	scope := map[string]any{"orgRef": s.org}
	if plan.Metadata.Project != nil {
		scope["projectRef"] = plan.Metadata.Project
	}
	if plan.Metadata.Environment != nil {
		scope["environmentRef"] = plan.Metadata.Environment
	}
	var page server.ApprovalPage
	decode(t, s.api.call(t, http.MethodGet, "/api/v1/organizations/"+s.org+"/approvals", approver.session, nil, nil),
		http.StatusOK, "list approvals", &page)
	var approval string
	for _, item := range page.Items {
		if item.Spec.PlanRef == plan.Metadata.Uid {
			approval = item.Metadata.Uid.String()
		}
	}
	if approval == "" {
		t.Fatalf("the held skip plan %s has no approval", plan.Metadata.Uid)
	}
	intent := maps.Clone(scope)
	intent["operation"], intent["targetRef"], intent["requestDigest"] = "approveApproval", approval, plan.Status.Digest
	headers := idempotentWith(s.proveAs(t, approver, intent))
	headers["If-Match"] = reply.etag
	decode(t, s.api.call(t, http.MethodPost, "/api/v1/organizations/"+s.org+"/approvals/"+approval+"/approve", approver.session,
		server.ApprovalDecision{}, headers), http.StatusOK, "approve the held skip", nil)
	digest, err := requestproof.ApplyDigest(plan.Status.Digest, approval)
	require(t, err)
	challenge := maps.Clone(scope)
	challenge["operation"], challenge["targetRef"], challenge["requestDigest"] = "applyChangePlan", plan.Spec.SubjectRef.Uid,
		"sha256:"+digest.String()
	headers = idempotent()
	headers["If-Match"] = reply.etag
	headers["Codename-Step-Up"] = s.provePlanApply(t, challenge)
	var operation server.Operation
	decode(t, s.api.call(t, http.MethodPost, "/api/v1/change-plans/"+plan.Metadata.Uid.String()+"/apply", s.owner.session,
		map[string]any{"approvalRef": approval}, headers), http.StatusAccepted, "apply the approved held skip", &operation)
	return operation
}

// proveAs returns a one-use step-up proof of a human other than the owner.
func (s *fullStack) proveAs(t *testing.T, human ownerAccount, intent map[string]any) string {
	t.Helper()
	var issued server.StepUpChallenge
	decode(t, s.api.call(t, http.MethodPost, "/api/v1/auth/step-up/challenge", human.session, intent, nil),
		http.StatusOK, "approval challenge", &issued)
	var proof server.StepUpProofIssued
	decode(t, s.api.call(t, http.MethodPost, "/api/v1/auth/step-up/verify", human.session, map[string]string{
		"challengeId": work.ID(issued.ChallengeId).String(), "totp": human.totp.code(t)}, nil), http.StatusOK, "approval proof", &proof)
	s.canary("approval proof", []byte(proof.Proof))
	return proof.Proof
}

// applyRelease plans the next release at the current generation and returns the apply answer.
func (r *deployTenant) applyRelease(t *testing.T, digest string) apiReply {
	t.Helper()
	plan := r.stack.plan(t, r.appPath()+"/releases/plan", map[string]any{
		"baseGeneration": r.appGeneration(t), "oci": map[string]string{"digest": digest},
	})
	return r.stack.apply(t, plan)
}

func (r *deployTenant) readOperation(t *testing.T, op server.Operation) server.Operation {
	t.Helper()
	var current server.Operation
	decode(t, r.owner.get(t, "read operation", "/api/v1/operations/"+op.Metadata.Uid.String()), http.StatusOK, "operation", &current)
	return current
}

// waitOperationStarted waits for the condition the cancellation review binds as started (an attempted step or a
// release command run) and for the signed envelope the stopped node cannot have answered.
func (r *deployTenant) waitOperationStarted(t *testing.T, op server.Operation) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Minute)
	for {
		var started, signed bool
		require(t, r.stack.admin.QueryRow(t.Context(), `SELECT EXISTS (SELECT FROM codename.operation_steps
WHERE org_id=$1 AND operation_id=$2 AND attempt>0) OR EXISTS (SELECT FROM codename.release_command_runs
WHERE org_id=$1 AND operation_id=$2), EXISTS (SELECT FROM codename.signed_envelopes WHERE org_id=$1 AND operation_id=$2)`,
			r.stack.org, op.Metadata.Uid.String()).Scan(&started, &signed))
		if started && signed {
			return
		}
		if time.Now().After(deadline) {
			r.stack.logOperationProgress(t, op.Metadata.Uid)
			t.Fatalf("operation %s did not lease and sign its first step: started %t, signed %t", op.Metadata.Uid, started, signed)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// assertNoWorkRetry requires that the queue never retried the operation's dispatch with E-WORK-001.
func (r *deployTenant) assertNoWorkRetry(t *testing.T, op server.Operation) {
	t.Helper()
	var retries int
	require(t, r.stack.admin.QueryRow(t.Context(), `SELECT count(*) FROM codename_queue.river_job j,
unnest(j.errors) e WHERE j.args->>'operation_id'=$1 AND e->>'error' LIKE '%E-WORK-001%'`,
		op.Metadata.Uid.String()).Scan(&retries))
	if retries != 0 {
		t.Fatalf("operation %s retried its dispatch %d times with E-WORK-001", op.Metadata.Uid, retries)
	}
}

// waitJournalHead waits for the returned session to record the journal head it presented after the hold.
func (n *stackNode) waitJournalHead(t *testing.T, after time.Time) {
	t.Helper()
	n.session.until(t, "journal head recorded by the returned session", func() bool {
		var observed time.Time
		err := n.s.admin.QueryRow(n.s.ctx, `SELECT observed_at FROM codename.agent_progress_checkpoints
WHERE org_id=$1 AND agent_id=$2 AND enrollment_generation=1`, n.org, n.agent).Scan(&observed)
		return err == nil && observed.After(after)
	})
}

func (r *deployTenant) waitReleaseAccepted(t *testing.T, op server.Operation) {
	t.Helper()
	deadline := time.Now().Add(time.Minute)
	for {
		var accepted bool
		require(t, r.stack.admin.QueryRow(t.Context(), `SELECT EXISTS (SELECT FROM codename.operations
WHERE org_id=$1 AND id=$2 AND release_id IS NOT NULL)`, r.stack.org, op.Metadata.Uid.String()).Scan(&accepted))
		if accepted {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("operation %s did not accept its release", op.Metadata.Uid)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func (n *stackNode) sessionID(t *testing.T) string {
	t.Helper()
	var active string
	require(t, n.s.admin.QueryRow(n.s.ctx, `SELECT coalesce(active_session_id::text,'') FROM codename.agent_progress_checkpoints
WHERE org_id=$1 AND agent_id=$2 AND enrollment_generation=1`, n.org, n.agent).Scan(&active))
	return active
}

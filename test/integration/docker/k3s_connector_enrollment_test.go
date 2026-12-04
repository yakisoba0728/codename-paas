//go:build integration

package docker_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"

	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/requestproof"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

func TestK3sConnectorEnrollmentProduct(t *testing.T) {
	namespace, gateway := os.Getenv("R3B_NAMESPACE"), os.Getenv("R3B_GATEWAY_NAMESPACE")
	if os.Getenv("CODENAME_TEST_K3S_PRODUCT") != "1" || namespace == "" || gateway == "" {
		t.Skip("CODENAME_TEST_K3S_PRODUCT=1 test/integration/kubernetes/run.sh host")
	}
	f := r2Setup(t, t.Context(), buildR2(t), work.Digest(must(hex.DecodeString(k3sImage))))
	f.startConnectorEnrollmentRoles()
	human := f.restApprover(6)
	cluster, target := human.connectCluster(namespace, gateway)

	node, enrolled, first := human.requestConnector(cluster, target, "k3s")
	human.decideConnector(enrolled, first, http.StatusOK, "")
	if code := first.exit(); code != 0 {
		t.Fatalf("connector enrollment returned %d: %s", code, first.output())
	}
	f.assertMismatchedGatewayBinding(node, enrolled, target, namespace, gateway)
	if status, body := human.verifyCluster(cluster); status != http.StatusUnprocessableEntity || !strings.Contains(string(body), "E-RUN-002") {
		t.Fatalf("verifyCluster for a refused Gateway binding returned %d: %s", status, body)
	}
	firstRelease := os.Getenv("CODENAME_TEST_CONNECTOR_FIRST_RELEASE") == "1" && os.Getenv("R3B_DISPOSABLE_PROFILE") == "1"
	if firstRelease {
		// The connector proves its evidence before it serves, so the operator attests first.
		f.attestEncryption(target, namespace)
	}
	peer := r2Peer{agent: enrolled.String(), target: target, enrollment: 1,
		certificate: filepath.Join(node.dir, "node.pem"), key: filepath.Join(node.dir, "node.key")}
	f.replacePeerCertificate(peer, -2*time.Hour, time.Hour)
	previous := f.peerFingerprint(peer)
	stop := f.serveEnrolledConnector(node, target, namespace, gateway)
	defer stop()
	// The released connector completes its live RBAC and NetworkPolicy probes before opening mTLS.
	f.waitWithin(2*time.Minute, "the next mTLS session activates the renewed certificate", func() bool {
		return f.certificateActivated(peer, previous)
	})
	f.waitWithin(2*time.Minute, "the registered connector holds a signed session lease", func() bool {
		var valid bool
		f.query(`SELECT EXISTS (SELECT FROM agent_progress_checkpoints c JOIN agents a ON (a.org_id,a.id)=(c.org_id,c.agent_id)
WHERE a.id=$1 AND a.target_id=$2 AND a.approved_roles=ARRAY['cluster-connector']::agent_role[]
  AND c.restart_capable AND c.docker_workload_lease_until>statement_timestamp())`, &valid, enrolled.String(), target.String())
		return valid
	})

	replacement, duplicate, second := human.requestConnector(cluster, target, "duplicate-k3s")
	human.decideConnector(duplicate, second, http.StatusConflict, "E-RES-002")
	replacement.assertNotEnrolled()
	if code := second.interrupt(); code != 2 {
		t.Fatalf("the refused enrollment ended with %d", code)
	}
	var count int
	f.query("SELECT count(*) FROM agents WHERE target_id=$1 AND revoked_at IS NULL", &count, target.String())
	if count != 1 {
		t.Fatalf("the cluster target has %d connector identities", count)
	}

	t.Run("first rollout", func(t *testing.T) {
		if !firstRelease {
			t.Skip("requires the disposable k3s profile and product cluster evidence")
		}
		f.deployUsingEnrolledConnector(t, namespace, gateway, target, enrolled)
	})
}

// TestK3sCandidateIngressBoundary checks the public registration contract on a
// disposable Ingress cluster, which has no Gateway API CRDs.
func TestK3sCandidateIngressBoundary(t *testing.T) {
	if os.Getenv("CN_TEST_VM_INGRESS_BOUNDARY") != "1" {
		t.Skip("CN_TEST_VM_INGRESS_BOUNDARY=1 requires a disposable Ingress VM")
	}
	_, admin, err := testkit.OpenK3s(os.Getenv("KUBECONFIG"))
	check(t, err)
	groups := must(admin.Discovery().ServerGroups())
	if slices.ContainsFunc(groups.Groups, func(group meta.APIGroup) bool {
		return group.Name == "gateway.networking.k8s.io"
	}) {
		t.Fatal("Ingress VM unexpectedly serves the Gateway API")
	}
	f := r2Setup(t, t.Context(), buildR2Binaries(t, "../../../cmd/codename-server"), work.Digest(must(hex.DecodeString(k3sImage))))
	f.startConnectorEnrollmentRoles()
	human := f.restApprover(1)
	body := r2Config{
		"name": "d035-ingress", "baseGeneration": 0, "namespace": "d035-ingress",
		"projectRef": "00000000-0000-4000-8000-0000000000a2", "environmentRef": "00000000-0000-4000-8000-0000000000a3",
		"spec": r2Config{"runtime": "kubernetes", "distribution": "k3s"},
	}
	path := "/api/v1/organizations/" + r2Org + "/clusters/connect/plan"
	status, response := human.send(human.sessions[0], http.MethodPost, path, body, map[string]string{"Idempotency-Key": rand.Text()})
	if status != http.StatusBadRequest && status != http.StatusUnprocessableEntity {
		t.Fatalf("Ingress-only registration returned %d: %s", status, response)
	}
	var count int
	f.query("SELECT count(*) FROM clusters WHERE org_id=$1 AND name='d035-ingress'", &count, r2Org)
	if count != 0 {
		t.Fatalf("refused Ingress-only registration created %d clusters", count)
	}
	t.Logf("Gateway API 미등록 Ingress VM에서 Gateway 없는 공개 연결 계획 거부 HTTP %d, 클러스터 저장 0", status)
}

func (a *r2RESTApprover) verifyCluster(cluster work.ID) (int, []byte) {
	path := "/api/v1/organizations/" + r2Org + "/clusters/" + cluster.String() + "/verify"
	return a.send(a.sessions[0], http.MethodPost, path, r2Config{}, nil)
}

func (a *r2RESTApprover) waitClusterVerified(cluster work.ID) {
	a.f.t.Helper()
	a.waitClusterVerifiedWithin(cluster, 20*time.Second)
}

func (a *r2RESTApprover) waitClusterVerifiedWithin(cluster work.ID, limit time.Duration) {
	a.f.t.Helper()
	var status int
	var response []byte
	a.f.waitWithin(limit, "the release API accepts signed cluster verification", func() bool {
		status, response = a.verifyCluster(cluster)
		if status == http.StatusUnprocessableEntity {
			return false
		}
		if status != http.StatusOK {
			a.f.t.Fatalf("verifyCluster returned %d: %s", status, response)
		}
		return true
	})
	var result server.VerifyCluster200JSONResponse
	check(a.f.t, json.Unmarshal(response, &result))
	if result.CheckedAt.IsZero() || len(result.Conditions) != 1 ||
		result.Conditions[0].Type != "ClusterVerified" || result.Conditions[0].Status != "True" {
		a.f.t.Fatalf("verifyCluster response: %s", response)
	}
}

func (f *r2Fixture) assertMismatchedGatewayBinding(node *r2EnrollingNode, agent, target work.ID, namespace, gateway string) {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
	defer cancel()
	pair := node.assertEnrolledOnTarget(agent, target.String())
	root := must(x509.ParseCertificate(pair.Certificate[len(pair.Certificate)-1]))
	client := must(agentwire.NewClient("https://"+f.gateway, root, f.caDigest, pair))
	defer client.CloseIdleConnections()
	stream := client.Open(ctx)
	defer func() { _ = stream.CloseRequest(); _ = stream.CloseResponse() }()
	mismatched := agentwire.GatewayBindingCapability(r2ID(r2Org), target, namespace, gateway, "r3b-gateway", "webalternate")
	hello := &agentwire.Hello{AgentId: agent.String(), OrgId: r2Org, TargetId: target.String(), InstallationId: r2Installation,
		TargetKind: agentwire.ClusterTarget, Roles: []agentwire.AgentRole{agentwire.ClusterConnector},
		EnrollmentGeneration: 1, TrustGeneration: 1, JournalSchemaVersion: 1, JournalInstance: agent.String(), JournalDigest: make([]byte, 32),
		AgentVersion: "0.1.0", ProtocolVersion: 1, MinProtocolVersion: 1, ClientNonce: make([]byte, 32),
		Capabilities: []string{mismatched, work.CapabilityRestart}}
	rand.Read(hello.ClientNonce)
	check(f.t, stream.Send(hello))
	reply, ok := must(stream.Receive()).(*agentwire.HelloResult)
	if !ok || reply.ObservationMode != agentwire.ObserveOnly || slices.Contains(reply.Capabilities, mismatched) {
		f.t.Fatalf("signer authorized a different Gateway listener: %v", reply)
	}
	signingKey := ed25519.NewKeyFromSeed(f.signSeed[:]).Public().(ed25519.PublicKey)
	if !ed25519.Verify(signingKey, must(agentwire.SigningInput(reply)), reply.GetCheckpointProof().GetSignature()) {
		f.t.Fatal("the listener refusal was not signed by the product signer")
	}
	private := pair.PrivateKey.(ed25519.PrivateKey)
	fingerprint := sha256.Sum256(private.Public().(ed25519.PublicKey))
	proof := &agentwire.JournalProof{JournalInstance: hello.JournalInstance, JournalDigest: hello.JournalDigest,
		SessionChallenge: reply.SessionChallenge, ReportProof: &agentwire.ReportProof{SessionId: reply.SessionId,
			AgentId: agent.String(), SessionChallenge: reply.SessionChallenge, KeyId: hex.EncodeToString(fingerprint[:])}}
	proof.ReportProof.Signature = ed25519.Sign(private, must(agentwire.SigningInput(proof)))
	check(f.t, stream.Send(proof))
	problem, ok := must(stream.Receive()).(*agentwire.ProtocolProblem)
	if !ok || problem.GetCode() != "observe-only" {
		f.t.Fatalf("gateway did not enforce the signed observe-only result: %v", problem)
	}
}

func (f *r2Fixture) startConnectorEnrollmentRoles() {
	f.t.Helper()
	apiUID, workerUID := strconv.Itoa(r2APIUID), strconv.Itoa(r2WorkerUID)
	f.write("api-enrollment.key", f.tokenKey[:], 0o400)
	f.write("api-enrollment-ca.pem", must(os.ReadFile(filepath.Join(f.root, "ca.pem"))), 0o400)
	f.docker("run", "--rm", "--network", "none", "-v", f.root+":/lab", "--entrypoint", "/bin/chown", roleImage,
		apiUID, "/lab/api-enrollment.key", "/lab/api-enrollment-ca.pem")
	f.mkdir("secret-keys", 0o700)
	// Run the shipped initializer as root, then copy only the role inputs with their original owners and modes.
	const initKeys = `umask 077; /codename-server init --api-uid "$1" --worker-uid "$2" --keys-dir /keys ` +
		`--recovery-kit-file /keys/recovery-master.age; cp -p /keys/secret-master.age /keys/secret-keys.json /keys/secret-recipients.json /out/`
	f.docker("run", "--rm", "--network", "none", "--user", "0:0", "--tmpfs", "/keys:mode=0700",
		"-v", f.root+"/codename-server:/codename-server:ro", "-v", f.root+"/secret-keys:/out",
		"--entrypoint", "/bin/sh", roleImage, "-ec", initKeys, "init-keys", apiUID, workerUID)
	f.mkdir("registry-inspection", os.ModeSetgid|0o750)
	f.docker("run", "--rm", "--network", "none", "-v", f.root+":/lab", "--entrypoint", "/bin/chown", roleImage,
		workerUID, "/lab/registry-inspection")
	const inspection = "CODENAME_REGISTRY_INSPECTION_SOCKET=/inspection/worker.sock"
	f.startRolesWithWorker(r2Config{"ReleaseRollouts": true}, []string{
		"-v", f.root + "/secret-keys/secret-master.age:/secret-master.age:ro",
		"-v", f.root + "/secret-keys/secret-keys.json:/secret-keys.json:ro",
		"-v", f.root + "/registry-inspection:/inspection",
		"-e", "CODENAME_SECRET_MASTER_KEY_FILE=/secret-master.age", "-e", "CODENAME_SECRET_KEYS_FILE=/secret-keys.json",
		"-e", inspection, "-e", "CODENAME_REGISTRY_INSPECTION_API_UID=" + apiUID,
	},
		"-v", f.root+"/secret-keys/secret-recipients.json:/secret-recipients.json:ro", "-v", f.root+"/registry-inspection:/inspection:ro",
		"-e", "CODENAME_SECRET_RECIPIENTS_FILE=/secret-recipients.json", "-e", inspection, "-e", "CODENAME_REGISTRY_INSPECTION_WORKER_UID="+workerUID,
		"-v", f.root+"/api-enrollment.key:/enrollment.key:ro", "-v", f.root+"/api-enrollment-ca.pem:/node-ca.pem:ro",
		"-e", "CODENAME_ENROLLMENT_URL=https://"+f.enrollment, "-e", "CODENAME_ENROLLMENT_TOKEN_KEY_FILE=/enrollment.key",
		"-e", "CODENAME_ENROLLMENT_CA_FILE=/node-ca.pem")
}

func (a *r2RESTApprover) connectCluster(namespace, gateway string) (work.ID, work.ID) {
	a.f.t.Helper()
	session := a.sessions[0]
	path := "/api/v1/organizations/" + r2Org + "/clusters/connect/plan"
	body := r2Config{
		"name": "product-k3s", "baseGeneration": 0, "namespace": namespace, "gatewayNamespace": gateway, "gatewayName": "r3b-gateway",
		"gatewayListener": "websecure", "projectRef": "00000000-0000-4000-8000-0000000000a2",
		"environmentRef": "00000000-0000-4000-8000-0000000000a3",
		"spec":           r2Config{"runtime": "kubernetes", "distribution": "k3s"},
	}
	status, response := a.send(session, http.MethodPost, path, body, map[string]string{"Idempotency-Key": rand.Text()})
	if status != http.StatusCreated {
		a.f.t.Fatalf("cluster plan returned %d: %s", status, response)
	}
	var plan server.ChangePlan
	check(a.f.t, json.Unmarshal(response, &plan))
	cluster := work.ID(plan.Spec.SubjectRef.Uid)
	headers := map[string]string{"Idempotency-Key": rand.Text(), "If-Match": strconv.Quote(string(plan.Status.Digest))}
	path = "/api/v1/change-plans/" + plan.Metadata.Uid.String() + "/apply"
	status, response = a.send(session, http.MethodPost, path, r2Config{}, headers)
	if status == http.StatusForbidden {
		digest := must(requestproof.ApplyDigest(string(plan.Status.Digest), ""))
		session, headers["Codename-Step-Up"] = a.stepUpAction("applyPlan", r2Org, cluster.String(), digest)
		headers["Idempotency-Key"] = rand.Text()
		status, response = a.send(session, http.MethodPost, path, r2Config{}, headers)
	}
	if status != http.StatusAccepted {
		a.f.t.Fatalf("cluster apply returned %d: %s", status, response)
	}
	var target work.ID
	a.f.query("SELECT id FROM targets WHERE cluster_id=$1 AND runtime='kubernetes'", &target, cluster.String())
	return cluster, target
}

func (a *r2RESTApprover) requestConnector(cluster, target work.ID, name string) (*r2EnrollingNode, work.ID, *r2EnrollmentRun) {
	a.f.t.Helper()
	body := r2Config{"kind": "enrollment", "targetRef": r2Config{"kind": "Cluster", "uid": cluster.String()},
		"roles": []string{"cluster-connector"}}
	digest := must(requestproof.Digest(must(json.Marshal(body))))
	session, proof := a.stepUpAction("createToken", r2Org, "", digest)
	status, payload := a.send(session, http.MethodPost, "/api/v1/organizations/"+r2Org+"/tokens", body,
		map[string]string{"Idempotency-Key": rand.Text(), "Codename-Step-Up": proof})
	if status != http.StatusCreated {
		a.f.t.Fatalf("enrollment token returned HTTP %d", status)
	}
	var issued server.TokenIssued
	check(a.f.t, json.Unmarshal(payload, &issued))
	clear(payload)
	node := a.f.enrollingNode(name)
	path := filepath.Join(node.dir, "session.json")
	var cfg r2Config
	check(a.f.t, json.Unmarshal(must(os.ReadFile(path)), &cfg))
	cfg["Role"], cfg["TargetID"] = "cluster-connector", target.String()
	cfg["EnrollmentAddress"], cfg["CAFingerprint"] = *issued.EnrollmentURL, strings.TrimPrefix(string(*issued.CaFingerprint), "sha256:")
	check(a.f.t, os.WriteFile(path, must(json.Marshal(cfg)), 0o600))
	token := []byte(issued.Token)
	defer clear(token)
	run := node.enroll(token)
	run.waitFor("is waiting for approval")
	return node, work.ID(issued.Metadata.Uid), run
}

func (a *r2RESTApprover) decideConnector(enrollment work.ID, run *r2EnrollmentRun, wantStatus int, wantCode string) {
	a.f.t.Helper()
	csr, generation := run.fingerprint(), a.generation(enrollment)
	incident := work.ID{}
	session, proof := a.stepUp(r2Org, enrollment, trust.EnrollmentApprovalDigest(enrollment, r2ID(r2Org), csr, incident))
	status, code := a.approve(session, proof, enrollment, csr, generation, incident)
	if status != wantStatus || code != wantCode {
		a.f.t.Fatalf("enrollment approval returned %d %s, want %d %s", status, code, wantStatus, wantCode)
	}
}

func (f *r2Fixture) serveEnrolledConnector(node *r2EnrollingNode, target work.ID, namespace, gateway string) func() {
	f.t.Helper()
	adminREST, admin, err := testkit.OpenK3s(os.Getenv("KUBECONFIG"))
	check(f.t, err)
	restricted := must(testkit.K3sServiceAccount(f.ctx, admin, adminREST, namespace, os.Getenv("R3B_CONNECTOR")))
	ca := adminREST.CAData
	if len(ca) == 0 {
		ca = must(os.ReadFile(adminREST.CAFile))
	}
	path := filepath.Join(node.dir, "cluster-ca.pem")
	check(f.t, os.WriteFile(path, ca, 0o600))
	token := filepath.Join(node.dir, "cluster-token")
	check(f.t, os.WriteFile(token, []byte(restricted.BearerToken), 0o600))
	rt := r2Config{
		"role": "cluster-connector", "runtime": "kubernetes", "installationId": r2Installation, "targetId": target,
		"enrollmentFile": filepath.Join(node.dir, "session.json"),
		"kubernetes": r2Config{
			"serviceAccount": r2Config{"server": adminREST.Host, "caFile": path, "tokenFile": token},
			"routing": r2Config{"Namespace": namespace, "Profile": "gateway", "Class": namespace,
				"Controller": "traefik.io/gateway-controller", "gatewayName": "r3b-gateway", "gatewayNamespace": gateway,
				"gatewayListener": "websecure", "listener": "websecure", "TLSSecret": "r3b-tls",
				"networkProbeImage": roleImageRepository + "@" + roleImageDigest},
		},
	}
	return f.runAgent("", rt, filepath.Join(node.dir, "runtime.log"))
}

func (f *r2Fixture) deployUsingEnrolledConnector(t *testing.T, namespace, gateway string, target, agent work.ID) (*k3sLab, k3sRelease) {
	t.Helper()
	_, admin, err := testkit.OpenK3s(os.Getenv("KUBECONFIG"))
	check(t, err)
	const start = "INSERT INTO codename.registry_accounts"
	_, application, found := strings.Cut(f.source("k3s_product_seed.sql"), start)
	if !found {
		t.Fatal("the rollout fixture does not define an application")
	}
	required := map[string]string{"kubernetes.io/os": "linux"}
	f.sql(strings.NewReplacer(k3sTarget, target.String(), "REPO", k3sRepository, "IMG_HEX", k3sImage, `"rollout":{"drainTimeout":4}`,
		`"rollout":{"drainTimeout":4},"scheduling":{"require":{"kubernetes.io/os":"linux"}}`).Replace(start + application))
	lab := &k3sLab{r2Fixture: f, namespace: namespace, gateway: gateway, admin: admin}
	t.Cleanup(func() { lab.removeTarget(target) })
	release := k3sRelease{
		plan: "00000000-0000-4000-8000-0000000001e0", operation: "00000000-0000-4000-8000-0000000001e1",
		revision: "00000000-0000-4000-8000-0000000001e2", outbox: "00000000-0000-4000-8000-0000000001e3", generation: 1,
	}
	lab.seedRelease(release)
	f.publishOperationStep(release.operation, release.outbox, 0)
	lab.waitSucceeded(release)
	lab.assertServing(release.revision)
	lab.assertSigned(release, []k3sStage{
		{"EnsureRevision", runtime.KubernetesPrepare, release.revision, ""},
		{"EnsureRevision", runtime.KubernetesShift, release.revision, ""},
		{"EnsureRevision", runtime.KubernetesShift, release.revision, release.revision},
	})
	var completed int
	f.query(`SELECT count(*) FROM work_receipts WHERE operation_id=$1 AND phase='Completed'
AND result_code IS NULL AND agent_id=$2 AND target_id=$3`, &completed, release.operation, agent.String(), target.String())
	if completed != 3 {
		t.Fatalf("registered connector completed %d signed works for the first rollout", completed)
	}
	lab.assertNodeLabels(release, required)
	return lab, release
}

// attestEncryption records the operator's Secret encryption attestation for
// the target against the hash the encrypted disposable k3s publishes.
func (f *r2Fixture) attestEncryption(target work.ID, namespace string) {
	f.t.Helper()
	_, admin, err := testkit.OpenK3s(os.Getenv("KUBECONFIG"))
	check(f.t, err)
	hash := must(testkit.K3sEncryptionHash(f.ctx, admin))
	if hash == "" {
		f.t.Fatal("the disposable k3s publishes no encryption configuration hash")
	}
	check(f.t, testkit.AttestSecretsEncryption(f.ctx, admin, namespace, &testkit.SecretsEncryptionAttestation{
		Target: target.String(), ObservedAt: time.Now(), EncryptionConfig: hash, Result: "encrypted"}))
	f.t.Cleanup(func() {
		check(f.t, testkit.AttestSecretsEncryption(context.WithoutCancel(f.ctx), admin, namespace, nil))
	})
}

// assertNodeLabels checks that the revision's approved spec, which the deploy
// plan checks, every signed revision work and the Deployment in the cluster
// require the same node labels.
func (lab *k3sLab) assertNodeLabels(release k3sRelease, want map[string]string) {
	lab.t.Helper()
	var approved map[string]string
	lab.query("SELECT immutable_spec->'placements'->0->'scheduling'->'require' FROM revisions WHERE id=$1", &approved, release.revision)
	if !maps.Equal(approved, want) {
		lab.t.Fatalf("the approved revision requires the node labels %v", approved)
	}
	rows, err := lab.r2Fixture.admin.Query(lab.ctx, `SELECT i.canonical_input FROM step_signing_intents i
JOIN signed_envelopes e USING (org_id,operation_id,step_no,sequence_no)
WHERE i.operation_id=$1 AND i.authorized_action='EnsureRevision'`, release.operation)
	check(lab.t, err)
	defer rows.Close()
	signed := 0
	for rows.Next() {
		var input []byte
		check(lab.t, rows.Scan(&input))
		labels := map[string]string{}
		for _, label := range must(agentwire.DecodeEnvelopeInput(input)).GetEnsureRevision().GetSettings().GetRequiredNodeLabels() {
			labels[label.GetKey()] = label.GetValue()
		}
		if !maps.Equal(labels, want) {
			lab.t.Fatalf("a signed revision work requires the node labels %v", labels)
		}
		signed++
	}
	check(lab.t, rows.Err())
	deployments := must(lab.admin.AppsV1().Deployments(lab.namespace).List(lab.ctx, meta.ListOptions{LabelSelector: k3sRevision + "=" + release.revision}))
	if signed < 3 || len(deployments.Items) != 1 || !maps.Equal(deployments.Items[0].Spec.Template.Spec.NodeSelector, want) {
		lab.t.Fatalf("%d signed revision works; the revision's Deployments select nodes by %v", signed, deployments.Items)
	}
}

// removeTarget deletes the workloads the connector made for the target, so a
// later rollout in the shared namespace starts without them.
func (lab *k3sLab) removeTarget(target work.ID) {
	lab.t.Helper()
	ctx := context.WithoutCancel(lab.ctx)
	owned := meta.ListOptions{LabelSelector: "codename.example/target=" + target.String()}
	deployments, services := lab.admin.AppsV1().Deployments(lab.namespace), lab.admin.CoreV1().Services(lab.namespace)
	check(lab.t, deployments.DeleteCollection(ctx, meta.DeleteOptions{PropagationPolicy: new(meta.DeletePropagationForeground)}, owned))
	for _, service := range must(services.List(ctx, owned)).Items {
		check(lab.t, services.Delete(ctx, service.Name, meta.DeleteOptions{}))
	}
	check(lab.t, wait.PollUntilContextTimeout(ctx, 250*time.Millisecond, time.Minute, true, func(ctx context.Context) (bool, error) {
		return len(must(deployments.List(ctx, owned)).Items) == 0 &&
			len(must(lab.admin.CoreV1().Pods(lab.namespace).List(ctx, owned)).Items) == 0, nil
	}))
}

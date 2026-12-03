//go:build integration

package docker_test

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/requestproof"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/testkit"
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
	stop := f.serveEnrolledConnector(node, target, namespace, gateway)
	defer stop()
	f.wait("the registered connector holds a signed session lease", func() bool {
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
		if os.Getenv("CODENAME_TEST_CONNECTOR_FIRST_RELEASE") != "1" || os.Getenv("R3B_DISPOSABLE_PROFILE") != "1" {
			t.Skip("requires the disposable k3s profile and product cluster evidence")
		}
		f.deployUsingEnrolledConnector(t, namespace, gateway, target, enrolled)
	})
}

func (f *r2Fixture) startConnectorEnrollmentRoles() {
	f.t.Helper()
	f.write("api-enrollment.key", f.tokenKey[:], 0o400)
	f.write("api-enrollment-ca.pem", must(os.ReadFile(filepath.Join(f.root, "ca.pem"))), 0o400)
	f.docker("run", "--rm", "--network", "none", "-v", f.root+":/lab", "--entrypoint", "/bin/chown", roleImage,
		"21003", "/lab/api-enrollment.key", "/lab/api-enrollment-ca.pem")
	f.startRolesWithWorker(r2Config{"ReleaseRollouts": true}, nil,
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
	session, proof := a.stepUp(r2Org, enrollment, trust.EnrollmentApprovalDigest(enrollment, r2ID(r2Org), csr, work.ID{}))
	status, code := a.approve(session, proof, enrollment, csr, generation)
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
				"gatewayListener": "websecure", "listener": "websecure", "TLSSecret": "r3b-tls"},
		},
	}
	return f.runAgent("", rt, filepath.Join(node.dir, "runtime.log"))
}

func (f *r2Fixture) deployUsingEnrolledConnector(t *testing.T, namespace, gateway string, target, agent work.ID) {
	t.Helper()
	_, admin, err := testkit.OpenK3s(os.Getenv("KUBECONFIG"))
	check(t, err)
	const start = "INSERT INTO codename.registry_accounts"
	_, application, found := strings.Cut(f.source("k3s_product_seed.sql"), start)
	if !found {
		t.Fatal("the rollout fixture does not define an application")
	}
	f.sql(strings.NewReplacer(k3sTarget, target.String(), "REPO", k3sRepository, "IMG_HEX", k3sImage).Replace(start + application))
	lab := &k3sLab{r2Fixture: f, namespace: namespace, gateway: gateway, admin: admin}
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
}

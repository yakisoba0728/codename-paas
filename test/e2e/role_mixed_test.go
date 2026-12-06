//go:build linux && deploy && integration

package e2e

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// TestE2E11IndependentRuntime runs inside the disposable Gateway profile, after the product tests checked the mixed release.
func TestE2E11IndependentRuntime(t *testing.T) {
	namespace, gateway := os.Getenv("R3B_NAMESPACE"), os.Getenv("R3B_GATEWAY_NAMESPACE")
	if os.Getenv("R3B_DISPOSABLE_PROFILE") != "1" || namespace == "" || gateway == "" {
		t.Skip("requires the disposable Gateway profile")
	}
	// profile.sh launches the prebuilt product binary from test/integration/docker.
	t.Chdir("../../e2e")
	// The profile uses 077 for kubeconfig. The stack stages executables and public CAs for other UIDs.
	previousUmask := syscall.Umask(0o022)
	t.Cleanup(func() { syscall.Umask(previousUmask) })
	s := startFullStack(t, prepareDeployStack)
	r := prepareDeployTenant(t, s, "e2e/independent-runtime")
	key := newRoleDeploy(t, s, r)
	layout, first := s.deployImage(t)
	r.deploy(t, s.daemons()[0], layout, first, key)
	connector := r.startMixedConnector(t, namespace, gateway)
	connector.session.stop()
	if connector.session.running() {
		t.Fatal("the Kubernetes connector must stay disconnected")
	}
	digest := r.installRoleImage(t, "independent", key)
	operation := r.releaseImage(t, digest)
	s.waitProductOperation(t, operation.Metadata.Uid, server.OperationPhaseSucceeded)
	if running := r.runningOn(t, r.node); len(running) != 1 || !strings.HasSuffix(running[0].Image, "@"+digest) || connector.session.running() {
		t.Fatal("the separate Docker application failed to advance during the Kubernetes session outage")
	}
	assertRoleCanaries(t, s)
	t.Log("등록·검증된 Kubernetes 커넥터 세션을 끊은 상태에서 같은 설치의 다른 Docker 앱이 새 digest로 전진함")
}

func (r *deployTenant) startMixedConnector(t *testing.T, namespace, gateway string) *stackNode {
	t.Helper()
	s := r.stack
	config, admin, err := testkit.OpenK3s(os.Getenv("KUBECONFIG"))
	require(t, err)
	owned, err := admin.CoreV1().Namespaces().Get(t.Context(), namespace, meta.GetOptions{})
	require(t, err)
	if owned.Labels["codename.example/test-run"] != namespace {
		t.Fatal("connector precondition requires the profile's owned disposable namespace")
	}
	parts := strings.Split(r.environment, "/")
	clusterPath := r.orgPath() + "/clusters"
	s.planApply(t, clusterPath+"/connect/plan", map[string]any{
		"name": "mixed-k3s", "baseGeneration": 0, "namespace": namespace,
		"gatewayNamespace": gateway, "gatewayName": "r3b-gateway", "gatewayListener": "websecure",
		"projectRef": parts[6], "environmentRef": parts[8],
		"spec": map[string]any{"runtime": "kubernetes", "distribution": "k3s"},
	})
	cluster := s.namedUID(t, clusterPath, "mixed-k3s")
	var target work.ID
	require(t, s.admin.QueryRow(t.Context(), `SELECT id FROM codename.targets WHERE org_id=$1 AND cluster_id=$2 AND runtime='kubernetes'`, s.org, cluster).Scan(&target))
	grant := s.grantEnrollment(t, cluster, "cluster-connector")
	node := s.layoutNode(t, "mixed-connector", testkit.DinDNode{}, s.org, cluster, target, grant)
	enroll := node.enroll(t, grant.token)
	enroll.waitFor(t, "is waiting for approval")
	node.approve(t, enroll.fingerprint(t))
	if code := enroll.exit(t); code != 0 {
		t.Fatalf("the Kubernetes connector did not enroll: %s", redacted(enroll.text()))
	}
	policyHash, err := testkit.K3sEncryptionHash(t.Context(), admin)
	require(t, err)
	if policyHash == "" {
		t.Fatal("the disposable cluster has no published encryption hash")
	}
	require(t, testkit.AttestSecretsEncryption(t.Context(), admin, namespace, &testkit.SecretsEncryptionAttestation{
		Target: target.String(), ObservedAt: time.Now(), EncryptionConfig: policyHash, Result: "encrypted",
	}))
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		require(t, testkit.AttestSecretsEncryption(cleanup, admin, namespace, nil))
	})
	limited, err := testkit.K3sServiceAccount(t.Context(), admin, config, namespace, os.Getenv("R3B_CONNECTOR"))
	require(t, err)
	s.canary("connector ServiceAccount token", []byte(limited.BearerToken))
	ca := config.CAData
	if len(ca) == 0 {
		ca, err = os.ReadFile(config.CAFile)
		require(t, err)
	}
	caPath, tokenPath := filepath.Join(node.dir, "cluster-ca.pem"), filepath.Join(node.dir, "cluster-token")
	require(t, os.WriteFile(caPath, ca, 0o600))
	require(t, os.WriteFile(tokenPath, []byte(limited.BearerToken), 0o600))
	node.startSession(t, map[string]any{
		"role": "cluster-connector", "runtime": "kubernetes", "installationId": s.installation, "targetId": target,
		"enrollmentFile": filepath.Join(node.dir, "session.json"),
		"kubernetes": map[string]any{
			"serviceAccount": map[string]any{"server": config.Host, "caFile": caPath, "tokenFile": tokenPath},
			"routing": map[string]any{"Namespace": namespace, "Profile": "gateway", "Class": namespace,
				"Controller": "traefik.io/gateway-controller", "gatewayName": "r3b-gateway", "gatewayNamespace": gateway,
				"gatewayListener": "websecure", "listener": "websecure", "TLSSecret": "r3b-tls",
				"networkProbeImage": strings.Replace(testkit.OCIImage, "busybox:1.37.0@", "busybox@", 1)},
		},
	}, nil)
	node.session.until(t, "the product verifies the enrolled Kubernetes connector", func() bool {
		var verified server.VerifyCluster200JSONResponse
		reply := s.api.call(t, http.MethodPost, clusterPath+"/"+cluster.String()+"/verify", s.owner.session, map[string]any{}, nil)
		if reply.status == http.StatusUnprocessableEntity {
			return false
		}
		decode(t, reply, http.StatusOK, "cluster verification", &verified)
		return len(verified.Conditions) == 1 && verified.Conditions[0].Type == "ClusterVerified" && verified.Conditions[0].Status == "True"
	})
	return node
}

//go:build linux && deploy && integration

package e2e

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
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
	r.deploy(t, s.daemons()[0], layout, digest, key)

	const env = "RUNTIME_TEST_TOKEN"
	var secretRef string
	for i := 0; i < 2; i++ {
		canary := rand.Text()
		s.canary(fmt.Sprintf("runtime secret v%d", i+1), []byte(canary))
		op := s.planApply(t, r.orgPath()+"/secret-refs/value/plan", map[string]any{
			"key": env, "purpose": "runtime", "value": canary, "baseGeneration": i,
		})
		s.waitProductOperation(t, op.Metadata.Uid, server.OperationPhaseSucceeded)
		require(t, s.admin.QueryRow(s.ctx, `SELECT id::text FROM codename.secret_refs WHERE org_id=$1 AND secret_key=$2`, s.org, env).Scan(&secretRef))
		bind := s.planApply(t, r.orgPath()+"/secret-refs/"+secretRef+"/bind/plan", server.SecretBindingPlan{
			ApplicationRef: server.UID(parseID(t, r.application)), BaseGeneration: r.appGeneration(t), Key: env,
			Delivery: "file", Service: "web", Version: i + 1,
		})
		s.waitProductOperation(t, bind.Metadata.Uid, server.OperationPhaseSucceeded)
		op = r.releaseImage(t, digest)
		s.waitProductOperation(t, op.Metadata.Uid, server.OperationPhaseSucceeded)
		r.checkRuntimeSecret(t, env, canary)
	}

	secretPath := r.orgPath() + "/secret-refs/" + secretRef
	var meta server.SecretRef
	decode(t, r.owner.get(t, "read rotated metadata", secretPath), http.StatusOK, "rotated secret", &meta)
	op := s.planApply(t, secretPath+"/revoke/plan", map[string]any{"baseGeneration": meta.Metadata.Generation})
	s.waitProductOperation(t, op.Metadata.Uid, server.OperationPhaseSucceeded)
	decode(t, r.owner.get(t, "read revoked metadata", secretPath), http.StatusOK, "revoked secret", &meta)
	if meta.Status == nil || meta.Status.Version != nil {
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
	r.checkRuntimeSecret(t, env, "")
	op = s.planApply(t, r.appPath()+"/restart/plan", map[string]any{"baseGeneration": r.appGeneration(t), "placementRef": r.placement})
	s.waitProductOperation(t, op.Metadata.Uid, server.OperationPhaseSucceeded)
	r.checkRuntimeSecret(t, env, "")
	for _, path := range []string{r.appPath(), r.appPath() + "/logs", r.environment + "/spec/export", r.orgPath() + "/secret-refs"} {
		decode(t, r.owner.get(t, "scan the released surface for runtime canaries", path), http.StatusOK, "secret redaction control", nil)
	}
	assertRoleCanaries(t, s)
	t.Skip("여정 전제: 시크릿 폐기 뒤 같은 앱을 유지하는 서명 후보 업그레이드 픽스처 미연결")
}

func (r *deployTenant) checkRuntimeSecret(t *testing.T, key, value string) {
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
		"-e", "CN_E2E_SECRET_PROBE_RESULT="+digest, rows[0].ID, "/responder", "-test.run=^TestInspectWorkloadSecret$")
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
	competing := s.plan(t, own.appPath()+"/releases/plan", map[string]any{
		"baseGeneration": own.appGeneration(t), "oci": map[string]string{"digest": next},
	})
	refused(t, s.apply(t, competing), http.StatusConflict, "E-RES-002")
	cancel := s.planApply(t, path+"/cancel/plan", map[string]any{"baseGeneration": queued.Metadata.Generation})
	s.waitProductOperation(t, cancel.Metadata.Uid, server.OperationPhaseSucceeded)
	s.waitProductOperation(t, queued.Metadata.Uid, server.OperationPhaseCancelled)
	victim.waitProductOperation(t, independent.Metadata.Uid, server.OperationPhaseSucceeded)
	if !slices.Equal(oldEngine, own.node.engineState(t)) {
		t.Fatal("the cancelled operation changed the disconnected workload engine")
	}

	resumed := own.releaseImage(t, next)
	own.node.startWorkload(t)
	own.node.session.until(t, "fresh gateway session after reconnect", func() bool {
		current := own.node.sessionID(t)
		return current != "" && current != firstSession
	})
	s.waitProductOperation(t, resumed.Metadata.Uid, server.OperationPhaseSucceeded)
	for _, tenant := range []*deployTenant{own, other} {
		tenant.assertRunningDigest(t, next)
	}
	stream := own.owner.get(t, "read own cancelled operation stream", path+"/stream")
	decode(t, stream, http.StatusOK, "cancel stream", nil)
	if !bytes.Contains(stream.body, []byte("Cancelled")) {
		t.Fatal("operation stream did not contain the cancelled terminal phase")
	}
	decode(t, own.owner.get(t, "read own workload logs", own.appPath()+"/logs"), http.StatusOK, "own logs", nil)
	hidden(t, own.owner.get(t, "reject cross-organization workload logs", other.appPath()+"/logs"))
	assertRoleCanaries(t, s)
	t.Skip("여정 전제: 실제 앱 로그 스풀·상한과 중단된 작업 임대 회수의 결속 단언 미연결")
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

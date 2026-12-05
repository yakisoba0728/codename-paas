//go:build integration

package docker_test

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	kubeexec "github.com/codename-dev/codename/internal/adapters/kubernetes"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/testkit"
)

// kubeRouteLab is the product's K adapter with the connector's configuration and its restricted service account,
// pointed at the profile's namespace and operator Gateway under a target and resource of this run only. Nothing of
// the run's resource exists in the cluster, so a route that passes every check before the write stops at the backend
// lookup and writes nothing.
type kubeRouteLab struct {
	adapter      *kubeexec.Executor
	ref          work.TargetRef
	installation work.ID
	resource     work.ID
	listener     string
}

func (g *gatewayLab) kubeRoutes(t *testing.T) *kubeRouteLab {
	t.Helper()
	config, admin, err := testkit.OpenK3s(os.Getenv("KUBECONFIG"))
	check(t, err)
	restricted := must(testkit.K3sServiceAccount(g.lab.ctx, admin, config, g.lab.namespace, os.Getenv("R3B_CONNECTOR")))
	var target, agent, installation, resource work.ID
	for _, value := range []*work.ID{&target, &agent, &installation, &resource} {
		must(rand.Read(value[:]))
	}
	k := &kubeRouteLab{ref: work.TargetRef{Kind: work.RuntimeKubernetes, TargetID: target, AgentID: agent},
		installation: installation, resource: resource}
	k.adapter = must(kubeexec.New(restricted, kubeexec.Config{
		Target: k.ref, Installation: installation, Namespace: g.lab.namespace, Profile: runtime.ProfileGateway,
		Class: g.lab.namespace, Controller: "traefik.io/gateway-controller", GatewayName: "r3b-gateway",
		GatewayNamespace: g.lab.gateway, GatewayListener: "websecure", Listener: "websecure", TLSSecret: "r3b-tls",
		NetworkProbeImage: roleImageRepository + "@" + roleImageDigest,
		Evidence: func(context.Context, runtime.TargetRef) kubeexec.Evidence {
			return kubeexec.Evidence{ExpiresAt: time.Now().Add(time.Minute), NetworkPolicyEnforced: os.Getenv("R3B_CNI_VERIFIED") == "1",
				SecretsEncrypted: true, RestrictedRBAC: true, CertificateReady: true, IngressControllerReady: true}
		},
	}))
	k.listener = must(k.adapter.VerifyCluster(g.lab.ctx, k.ref)).GatewayHostname
	if k.listener != gatewayRouteHost {
		t.Fatalf("the K adapter read the Gateway listener hostname %q, want %q", k.listener, gatewayRouteHost)
	}
	return k
}

func (k *kubeRouteLab) spec(host runtime.ApprovedHostname) runtime.KubernetesRouteSpec {
	return runtime.KubernetesRouteSpec{Ref: runtime.ResourceRef{ID: k.resource, Generation: 1, Fence: 1}, Hostname: host,
		Profile: runtime.ProfileGateway, PortName: "http"}
}

func (k *kubeRouteLab) apply(ctx context.Context, action work.TypedAction) (runtime.Receipt, error) {
	var digest work.Digest
	must(rand.Read(digest[:]))
	key := work.WorkKey{InstallationID: k.installation, OrganizationID: work.ID{0x51}, OperationID: work.ID{0x52}, Step: 1,
		TargetID: k.ref.TargetID}
	return k.adapter.Apply(ctx, must(runtime.BindVerifiedEnvelope(key, k.ref, action, digest)))
}

// passesToBackend is the control of the K adapter pair: the route reaches the backend lookup, past the kind dispatch and the
// Gateway listener check, and writes nothing.
func (k *kubeRouteLab) passesToBackend(t *testing.T, ctx context.Context, host runtime.ApprovedHostname) {
	t.Helper()
	receipt, err := k.apply(ctx, must(runtime.NewKubernetesRoute(k.spec(host))))
	if !errors.Is(err, kubeexec.ErrBackend) || receipt.Outcome != runtime.OutcomeRejected {
		t.Fatalf("control: the route for %s did not reach the backend lookup: %+v %v", host, receipt, err)
	}
	t.Logf("대조군: K 어댑터가 작업 종류(ApplyRoute)와 Gateway 리스너 호스트 %s를 확인한 뒤 백엔드 조회로 진행, 이 실행의 자원 Service가 없어 쓰지 않음(%v)",
		host, err)
}

// listenerHostPair is conformance evidence (§2.2) of the K adapter for the route host cell, not a K effect of the
// cell: v0.1 issues no route work to a Kubernetes target (edge_work.go:97-98 reads Docker groups and the edge role,
// prepare_step.go:51-59 prepares Docker steps only) and the connector's binder accepts EnsureRevision and
// RetireRevision only (internal/agent/executor/kubernetes.go:29-34), so the ledger keeps the K side partial. The K
// adapter reads the operator Gateway listener's hostname (checkGateway, capabilities.go:187-188) and refuses a route
// outside it before it writes anything (applyVerified → AllowsKubernetesHostname, executor.go:213-214). The control
// routes the listener's host; the attack differs only in the host.
func (g *gatewayLab) listenerHostPair(t *testing.T, attack runtime.ApprovedHostname) {
	t.Helper()
	k := g.kubeRoutes(t)
	k.passesToBackend(t, g.lab.ctx, gatewayRouteHost)
	receipt, err := k.apply(g.lab.ctx, must(runtime.NewKubernetesRoute(k.spec(attack))))
	if err == nil || errors.Is(err, kubeexec.ErrBackend) || !strings.HasSuffix(err.Error(), ": gateway_hostname") ||
		receipt.Outcome != runtime.OutcomeRejected || receipt.Code != string(errcode.RUN002) {
		t.Fatalf("attack: the K adapter did not refuse the host %s outside the Gateway listener %s: %+v %v",
			attack, k.listener, receipt, err)
	}
	t.Logf("§2.2 적합성(K 효과 아님): K 어댑터가 Gateway 리스너(%s) 밖 호스트 %s를 쓰기 전에 거부(%s, %v)", k.listener, attack, receipt.Code, err)
	g.serve(string(attack), http.StatusNotFound)
}

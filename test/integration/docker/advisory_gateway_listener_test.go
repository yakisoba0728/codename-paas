//go:build integration

package docker_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	kubeexec "github.com/codename-dev/codename/internal/adapters/kubernetes"
	nodeexec "github.com/codename-dev/codename/internal/agent/executor"
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/workcodec"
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

// passesToBackend is the control of the K pairs: the route reaches the backend lookup, past the kind dispatch and the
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

// listenerHostPair is the K side of the route host cell whose attack depends on runtime state: what the Gateway
// listener serves. The corresponding K state is the operator's Gateway listener; the product's K adapter reads its
// hostname (checkGateway, capabilities.go:187-188) and refuses a route outside it before it writes anything
// (applyVerified → AllowsKubernetesHostname, executor.go:213-214). The control routes the listener's host; the attack
// differs only in the host. The v0.1 wire does not reach this adapter path: the CP signs no route work for the cluster
// connector and the connector's binder accepts EnsureRevision and RetireRevision only
// (internal/agent/executor/kubernetes.go:29-34).
func (g *gatewayLab) listenerHostPair(t *testing.T, attack runtime.ApprovedHostname) string {
	t.Helper()
	k := g.kubeRoutes(t)
	k.passesToBackend(t, g.lab.ctx, gatewayRouteHost)
	receipt, err := k.apply(g.lab.ctx, must(runtime.NewKubernetesRoute(k.spec(attack))))
	if err == nil || errors.Is(err, kubeexec.ErrBackend) || !strings.HasSuffix(err.Error(), ": gateway_hostname") ||
		receipt.Outcome != runtime.OutcomeRejected || receipt.Code != string(errcode.RUN002) {
		t.Fatalf("attack: the K adapter did not refuse the host %s outside the Gateway listener %s: %+v %v",
			attack, k.listener, receipt, err)
	}
	t.Logf("제품 거부: K 어댑터가 Gateway 리스너(%s) 밖 호스트 %s를 쓰기 전에 거부(%s, %v)", k.listener, attack, receipt.Code, err)
	g.serve(string(attack), http.StatusNotFound)
	return receipt.Code
}

// kindRoute is a K route under an action kind of the test's choosing, as routeAction is for the edge.
type kindRoute struct {
	kind work.ActionKind
	spec runtime.KubernetesRouteSpec
}

func (a kindRoute) Kind() work.ActionKind                  { return a.kind }
func (a kindRoute) Resource() runtime.ResourceRef          { return a.spec.Ref }
func (a kindRoute) Spec() runtime.KubernetesRouteSpec      { return a.spec }
func (a kindRoute) RouteSpec() runtime.KubernetesRouteSpec { return a.spec }

// kindPair is the K side of the action kind cell. Two K checks tell an action from the kind it claims.
//
//   - Connector wire (first on the K path): the connector's binder verifies the envelope digests, and the work key
//     input refuses an envelope whose declared action is not the action of its input (CheckEnvelopeDigests →
//     WorkKeyInput, workcodec/signing.go:90-97, common agent core). The control is a revision for the cluster
//     connector signed by this run's key; the attack declares the same input as RunBuild, with the digests and the
//     signature recomputed where the codec allows it.
//   - K adapter: Apply dispatches on the action's own type (executor.go:177-197), so route work declared under another
//     kind is unsupported before the cluster is read. The control is the route of the listener's host; the attack is
//     the same route declared as RunBuild.
func (g *gatewayLab) kindPair(t *testing.T) string {
	t.Helper()
	k := g.kubeRoutes(t)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	binder := nodeexec.KubernetesRevisionBinder{Target: k.ref, Installation: k.installation, Namespace: g.lab.namespace,
		Verify: func(_ context.Context, keyID string, message, signature []byte) error {
			if keyID != "advisory-run" || !ed25519.Verify(public, message, signature) {
				return workcodec.ErrWorkDenied
			}
			return nil
		}}
	revision := must(runtime.NewKubernetesRevision(runtime.KubernetesRevisionSpec{Stage: runtime.KubernetesPrepare,
		Ref: runtime.ResourceRef{ID: k.resource, Generation: 1, Fence: 1}, RevisionID: work.ID{0x53},
		Repository: roleImageRepository, Digest: g.image, Replicas: 1}))
	control := &workcodec.SignedEnvelope{
		InstallationId: k.installation.String(), OrgId: work.ID{0x51}.String(), AgentId: k.ref.AgentID.String(),
		TargetId: k.ref.TargetID.String(), TargetKind: workcodec.ClusterTarget, Role: workcodec.ClusterConnector,
		OperationId: work.ID{0x52}.String(), ResourceId: k.resource.String(), ResourceGeneration: 1, ResourceFence: 1,
		SigningFormat: 1, KeyId: "advisory-run", Scope: agentv1.WorkScope_WORK_SCOPE_ORGANIZATION,
		Action: agentv1.Action_ACTION_ENSURE_REVISION, Input: must(agentwire.KubernetesRevisionInput(revision, g.lab.namespace)),
	}
	seal := func(envelope *workcodec.SignedEnvelope) {
		if digest, err := workcodec.InputDigest(envelope.Input); err == nil {
			envelope.InputDigest = digest[:]
		}
		if digest, err := workcodec.WorkDigest(envelope); err == nil {
			envelope.WorkDigest = digest[:]
		}
		if message, err := workcodec.SigningInput(envelope); err == nil {
			envelope.Signature = ed25519.Sign(private, message)
		}
	}
	seal(control)
	if bound, err := binder.Bind(g.lab.ctx, control); err != nil || bound.Action().Kind() != work.ActionEnsureRevision {
		t.Fatalf("control: the connector binder refused the revision signed for it: %v", err)
	}
	attack := workcodec.Clone(control)
	attack.Action = agentv1.Action_ACTION_RUN_BUILD
	seal(attack)
	if bound, err := binder.Bind(g.lab.ctx, attack); !errors.Is(err, workcodec.ErrWorkDenied) {
		t.Fatalf("attack: the connector binder bound a revision declared as RunBuild as %v: %v", bound.Action(), err)
	}
	t.Log("커넥터 배선: 같은 입력을 RunBuild로 선언한 봉투를 바인더가 거부(작업 키 입력의 action·input 일치), 대조군 EnsureRevision 봉투는 바인딩")

	k.passesToBackend(t, g.lab.ctx, gatewayRouteHost)
	receipt, err := k.apply(g.lab.ctx, kindRoute{work.ActionRunBuild, k.spec(gatewayRouteHost)})
	if !errors.Is(err, runtime.ErrUnsupported) || receipt.Outcome != runtime.OutcomeRejected || receipt.Code != string(errcode.RUN001) {
		t.Fatalf("attack: the K adapter did not refuse a route declared as RunBuild as unsupported: %+v %v", receipt, err)
	}
	t.Logf("제품 거부: K 어댑터가 RunBuild로 선언한 라우트를 클러스터를 읽기 전에 거부(%s, %v)", receipt.Code, err)
	return receipt.Code
}

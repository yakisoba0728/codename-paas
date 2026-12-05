//go:build integration

package docker_test

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/routing"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	gateway "sigs.k8s.io/gateway-api/apis/v1"
)

// gatewayLabDNS is the zone the disposable lab answers for the manual DNS ownership proof of a route. The lab has no
// public DNS, so the API's route verifier is the product's VerifyPendingHost over this zone instead of the public
// resolver: the record name, the token, its expiry and the claim are the product's, and only the lookup is the lab's.
// The test publishes the TXT record the plan names, as the operator would.
type gatewayLabDNS struct {
	mu      sync.Mutex
	records map[string][]string
}

func newGatewayLabDNS() *gatewayLabDNS { return &gatewayLabDNS{records: map[string][]string{}} }

func (z *gatewayLabDNS) publish(name, value string) {
	z.mu.Lock()
	defer z.mu.Unlock()
	z.records[strings.TrimSuffix(name, ".")] = append(z.records[strings.TrimSuffix(name, ".")], value)
}

func (z *gatewayLabDNS) observe(_ context.Context, name string) (routing.TXTObservations, error) {
	z.mu.Lock()
	defer z.mu.Unlock()
	values := z.records[strings.TrimSuffix(name, ".")]
	if len(values) == 0 {
		return routing.TXTObservations{}, errcode.ROUTE002
	}
	return routing.TXTObservations{Authoritative: append([]string(nil), values...), Public: append([]string(nil), values...)}, nil
}

func (z *gatewayLabDNS) verify(ctx context.Context, claim ports.HostClaim, token ports.PendingTXT, now time.Time) error {
	return routing.VerifyPendingHost(ctx, claim, token, z.observe, now)
}

// signerKubernetesRoute is the API's K route capability check as the product wires it (cp/bootstrap/api.go and
// transition_review.go): the signer role's KubernetesRouteAgreed for the installation, read with the signer's database
// role. The in-process API has no signer IPC endpoint, so the test calls the same product check directly.
func (f *r2Fixture) signerKubernetesRoute() ports.KubernetesRouteCapabilityChecker {
	f.t.Helper()
	store := must(postgres.Open(f.ctx, f.dsns["signer"], postgres.Signer, 1))
	f.t.Cleanup(store.Close)
	installation := r2ID(r2Installation)
	return func(ctx context.Context, request ports.KubernetesRouteCapabilityCheck) error {
		if request.Scope.InstallationID != installation {
			return errcode.RUN001
		}
		if agreed, err := store.KubernetesRouteAgreed(ctx, request); err != nil || !agreed {
			return errcode.RUN001
		}
		return nil
	}
}

// gatewayProductRoute is one route of the own application on the Kubernetes group through the product: the API plans
// it (manual DNS, the operator publishes the TXT record the plan names), the human applies it, the worker and signer
// issue ApplyRoute to the cluster connector and the connector applies it. applying, when set, observes the route while
// the connector applies it. It returns the route and the operation once the operation ends.
type gatewayProductRoute struct {
	route, operation, phase, receipts string
	// signed is the host of the signed ApplyRoute the cluster-connector role received.
	signed string
}

func (g *gatewayLab) productRoute(t *testing.T, name, host string, applying func(route string)) gatewayProductRoute {
	t.Helper()
	g.lab.waitFreshClusterVerification()
	body := g.route(name, func(spec r2Config) { spec["host"] = host })
	var plan server.ChangePlan
	g.api.call(http.MethodPost, r4RESTEnv+"/routes/plan", body, "", http.StatusCreated, &plan)
	if plan.Status == nil || plan.Status.OwnershipChallenge == nil {
		t.Fatalf("the manual DNS route plan for %s named no ownership record", host)
	}
	g.dns.publish(plan.Status.OwnershipChallenge.TxtName, plan.Status.OwnershipChallenge.TxtValue)
	r := gatewayProductRoute{route: work.ID(plan.Spec.SubjectRef.Uid).String()}
	r.operation = work.ID(g.api.apply(plan).Metadata.Uid).String()
	if applying != nil {
		applying(r.route)
	}
	r.phase = g.lab.waitK3sRoutePhase(r.operation, "Succeeded", "Failed", "PartiallyApplied", "Held", "Cancelled")
	var raw []byte
	var role string
	check(t, g.f.admin.QueryRow(g.lab.ctx, `SELECT i.canonical_input,i.role::text FROM step_signing_intents i
JOIN signed_envelopes e USING (org_id,operation_id,step_no,sequence_no)
WHERE i.operation_id=$1 AND i.authorized_action='ApplyRoute'`, r.operation).Scan(&raw, &role))
	signed := must(agentwire.DecodeEnvelopeInput(raw)).GetApplyRoute()
	if role != "cluster-connector" || signed.GetRouteId() != r.route || signed.GetGatewayName() != "r3b-gateway" ||
		signed.GetGatewayNamespace() != g.lab.gateway || signed.GetGatewayListener() != "websecure" || signed.GetRemove() {
		t.Fatalf("route %s: the signed ApplyRoute is not the cluster connector's for the approved listener: role=%s %v", r.route, role, signed)
	}
	r.signed = signed.GetHost()
	g.f.query(`SELECT coalesce(string_agg(phase||':'||coalesce(result_code,''),',' ORDER BY committed_at),'') FROM work_receipts
WHERE operation_id=$1 AND phase<>'Accepted'`, &r.receipts, r.operation)
	t.Logf("K 제품 라우트 %s(%s): 계획 201 -> 적용 202 -> signer가 cluster-connector에 ApplyRoute(host=%s, listener=websecure) 서명 -> 작업 %s, 영수증 %s",
		r.route, host, r.signed, r.phase, r.receipts)
	return r
}

// refuseListenerHost is the K half of GHSA-5qmc on the product path. The route claims a host that the operator's
// Gateway listener does not serve (the runtime state the attack relies on). The CP plans and signs it (the host has
// a public form and no reservation), and the connector's listener host check (applyVerified →
// CapabilitySet.AllowsKubernetesHostname) refuses it before writing: the receipt is E-RUN-002, no HTTPRoute is
// written and the Gateway does not serve the host. The refused route's own operation is the only work it adds; the
// cell compares every other operation, intent, envelope and receipt.
func (g *gatewayLab) refuseListenerHost(t *testing.T, host string) string {
	t.Helper()
	r := g.productRoute(t, "advisory-listener-attack", host, nil)
	g.refused = r.operation
	owned := g.lab.ownedHTTPRoutes(r.route)
	if r.signed != host || r.phase == "Succeeded" || r.receipts != "Rejected:"+string(errcode.RUN002) || len(owned) != 0 {
		t.Fatalf("attack: the connector did not refuse the signed route for %s outside the listener: phase=%s receipts=%s HTTPRoutes=%d",
			host, r.phase, r.receipts, len(owned))
	}
	g.serve(host, http.StatusNotFound)
	t.Logf("제품 거부: 리스너(route.r3b.test) 밖 호스트 %s의 서명 ApplyRoute를 커넥터가 쓰기 전에 거부 -> %s, HTTPRoute 0, Gateway 404",
		host, r.receipts)
	return string(errcode.RUN002)
}

// acceptListenerHost is the control of GHSA-5qmc on K: the same route path with the listener's host. The connector
// writes the HTTPRoute owned by the route on the signed listener, the Gateway accepts it and serves the host. The
// connector's own confirmation probes the public host with public DNS and roots, which the disposable lab lacks, so
// the confirmation may fail after the write; the connector then restores the starting state in the same Apply
// (R-KR12, T-KR14(a)): the HTTPRoute it created is deleted and the receipt is Rejected with E-ROUTE-002. The HTTPRoute
// is therefore observed while the connector confirms it, and the Gateway's acceptance and answer are what tell the
// control from the attack.
func (g *gatewayLab) acceptListenerHost(t *testing.T) {
	t.Helper()
	var owned []gateway.HTTPRoute
	r := g.productRoute(t, "advisory-listener-control", gatewayRouteHost, func(route string) {
		g.lab.wait("the Gateway accepts the connector's HTTPRoute on the signed listener", time.Minute, func() bool {
			owned = g.lab.ownedHTTPRoutes(route)
			return len(owned) == 1 && len(owned[0].Status.Parents) > 0 &&
				apimeta.IsStatusConditionTrue(owned[0].Status.Parents[0].Conditions, string(gateway.RouteConditionAccepted))
		})
		g.serve(gatewayRouteHost, http.StatusOK)
	})
	left := len(g.lab.ownedHTTPRoutes(r.route))
	if r.signed != gatewayRouteHost || len(owned[0].Spec.Hostnames) != 1 || string(owned[0].Spec.Hostnames[0]) != gatewayRouteHost ||
		!(r.phase == "Succeeded" && left == 1 || r.receipts == "Rejected:"+string(errcode.ROUTE002) && left == 0) {
		t.Fatalf("control: the listener host route was not applied: phase=%s receipts=%s HTTPRoutes=%+v left=%d",
			r.phase, r.receipts, owned, left)
	}
	t.Logf("대조군: 같은 경로의 리스너 호스트 %s 라우트 -> 커넥터가 HTTPRoute %s를 쓰고 Gateway Accepted·200 응답, 작업 %s(%s), 남은 HTTPRoute %d",
		gatewayRouteHost, owned[0].Name, r.phase, r.receipts, left)
}

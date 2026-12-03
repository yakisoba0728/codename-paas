package kubernetes

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"

	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	gateway "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

func TestGatewayNamespacePolicy(t *testing.T) {
	for _, tt := range []struct {
		name, namespace, policy, change, field string
	}{
		{name: "same TLS namespace", namespace: "fixture", field: "gateway_tls_namespace"},
		{name: "cross defaults to same", namespace: "operator", field: "gateway_allowed_routes"},
		{name: "cross explicit same", namespace: "operator", policy: `{"from":"Same"}`, field: "gateway_allowed_routes"},
		{name: "cross all", namespace: "operator", policy: `{"from":"All"}`},
		{name: "cross selector", namespace: "operator", policy: `{"from":"Selector","selector":{"matchLabels":{"test":"true"}}}`},
		{name: "cross selector mismatch", namespace: "operator", policy: `{"from":"Selector","selector":{"matchLabels":{"test":"false"}}}`, field: "gateway_allowed_routes"},
		{name: "cross none", namespace: "operator", policy: `{"from":"None"}`, field: "gateway_allowed_routes"},
		{name: "cross stale program status", namespace: "operator", policy: `{"from":"All"}`, change: "Programmed", field: "gateway_programmed"},
		{name: "cross stale certificate status", namespace: "operator", policy: `{"from":"All"}`, change: "ResolvedRefs", field: "gateway_resolved_refs"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			executor, server := gatewayPolicyFixture(t, tt.namespace, tt.policy, tt.change)
			caps, err := executor.Capabilities(t.Context(), executor.config.Target)
			if err != nil {
				t.Fatal(err)
			}
			if tt.field != "" {
				assertGatewayPolicyDenied(t, executor, server, caps, tt.field)
				return
			}
			if len(caps.Diagnostics) != 0 || !caps.AllowsKubernetesHostname("sub.app.test") ||
				caps.AllowsKubernetesHostname("app.subtest") || caps.AllowsKubernetesHostname("test") {
				t.Fatalf("unexpected verified capability: %+v", caps)
			}
		})
	}
}

func gatewayPolicyFixture(t *testing.T, namespace, policy, staleCondition string) (*Executor, *apiFixture) {
	t.Helper()
	executor, server := fixtureExecutor(t, runtime.ProfileGateway)
	executor.config.GatewayNamespace = namespace
	var gw gateway.Gateway
	if err := json.Unmarshal([]byte(gatewayJSON), &gw); err != nil {
		t.Fatal(err)
	}
	gw.Namespace = namespace
	listener := &gw.Spec.Listeners[0]
	listener.AllowedRoutes = nil
	if policy != "" {
		listener.AllowedRoutes = &gateway.AllowedRoutes{Namespaces: &gateway.RouteNamespaces{}}
		if err := json.Unmarshal([]byte(policy), listener.AllowedRoutes.Namespaces); err != nil {
			t.Fatal(err)
		}
	}
	listener.TLS.CertificateRefs[0].Namespace = new(gateway.Namespace(namespace))
	for _, conditions := range [][]meta.Condition{gw.Status.Conditions, gw.Status.Listeners[0].Conditions} {
		for i := range conditions {
			if conditions[i].Type == staleCondition {
				conditions[i].ObservedGeneration = 0
			}
		}
	}
	raw, err := json.Marshal(gw)
	if err != nil {
		t.Fatal(err)
	}
	server.put(gwPath, "")
	server.put(gatewayAPI+"/v1/namespaces/"+namespace+"/gateways/fixture", string(raw))
	return executor, server
}

func assertGatewayPolicyDenied(t *testing.T, executor *Executor, server *apiFixture, caps runtime.CapabilitySet, field string) {
	t.Helper()
	if !slices.ContainsFunc(caps.Diagnostics, func(d runtime.Diagnostic) bool { return d.Field == field }) {
		t.Fatalf("expected diagnostic %s: %+v", field, caps.Diagnostics)
	}
	action := runtime.KubernetesRevisionSpec{Ref: fixtureRef(), RevisionID: work.ID{9}, Repository: "registry.example/app",
		Digest: work.Digest{7}, Port: 8080, Replicas: 1}
	receipt, err := executor.Apply(t.Context(), bound(t, executor, revisionAction(t, action)))
	if !errors.Is(err, errcode.RUN002) || receipt.Code != string(errcode.RUN002) || receipt.Outcome != runtime.OutcomeRejected {
		t.Fatalf("expected observation-only rejection: %+v %v", receipt, err)
	}
	if posts, patches := server.counts(); posts != 0 || patches != 0 {
		t.Fatal("rejected Gateway policy attempted writes")
	}
}

func TestGatewayRouteParentNamespace(t *testing.T) {
	executor, _ := fixtureExecutor(t, runtime.ProfileGateway)
	action := runtime.KubernetesRouteSpec{Ref: fixtureRef(), Profile: runtime.ProfileGateway, Hostname: "app.test", Port: 80}
	for _, ns := range []string{"fixture", "operator"} {
		executor.config.GatewayNamespace = ns
		route := executor.httpRoute(executor.metadata(action.Ref), action)
		route.Generation = 1
		parent := route.Spec.ParentRefs[0]
		if route.Namespace != "fixture" || parent.Namespace == nil || string(*parent.Namespace) != ns {
			t.Fatalf("wrong namespace for route or parent: %s %+v", route.Namespace, parent)
		}
		route.Status.Parents = []gateway.RouteParentStatus{{
			ParentRef: parent, ControllerName: gateway.GatewayController(executor.config.Controller),
			Conditions: []meta.Condition{
				{Type: "Accepted", Status: meta.ConditionTrue, ObservedGeneration: 1},
				{Type: "ResolvedRefs", Status: meta.ConditionTrue, ObservedGeneration: 1},
			},
		}}
		if !executor.routeAccepted(route) {
			t.Fatal("expected configured parent to be accepted")
		}
		route.Status.Parents[0].ParentRef.Namespace = nil
		if executor.routeAccepted(route) != (ns == "fixture") {
			t.Fatal("omitted status namespace must resolve to the route namespace")
		}
		route.Status.Parents[0].ParentRef = parent
		route.Spec.ParentRefs[0].Namespace = new(gateway.Namespace("unregistered"))
		if executor.routeAccepted(route) {
			t.Fatal("accepted status matched a parent that the route no longer references")
		}
	}
}

func TestGatewayListenerMatchesApprovedPlan(t *testing.T) {
	for _, planListener := range []string{"", "different-listener"} {
		executor, server := gatewayPolicyFixture(t, "operator", `{"from":"All"}`, "")
		executor.config.GatewayListener = planListener
		caps, err := executor.Capabilities(t.Context(), executor.config.Target)
		if err != nil {
			t.Fatal(err)
		}
		assertGatewayPolicyDenied(t, executor, server, caps, "gateway_listener_plan")
	}
}

func TestGatewayListenerTLSMode(t *testing.T) {
	for _, mode := range []*gateway.TLSModeType{nil, new(gateway.TLSModeTerminate), new(gateway.TLSModePassthrough)} {
		executor, server := gatewayPolicyFixture(t, "operator", `{"from":"All"}`, "")
		gw, err := executor.gateway.Gateways("operator").Get(t.Context(), "fixture", meta.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		gw.Spec.Listeners[0].TLS.Mode = mode
		raw, err := json.Marshal(gw)
		if err != nil {
			t.Fatal(err)
		}
		server.put(gwPath, string(raw))
		caps, err := executor.Capabilities(t.Context(), executor.config.Target)
		if err != nil {
			t.Fatal(err)
		}
		if mode != nil && *mode == gateway.TLSModePassthrough {
			assertGatewayPolicyDenied(t, executor, server, caps, "gateway_listener_tls")
		} else if len(caps.Diagnostics) != 0 {
			t.Fatalf("terminating listener reported unverified: %+v", caps.Diagnostics)
		}
	}
}

package executor

import (
	"bytes"
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

type gatewayRouteFields struct {
	namespace, gateway, gatewayNamespace, listener, portName string
	profile                                                  uint64
}

func gatewayRouteEnvelope(t *testing.T, f gatewayRouteFields) (KubernetesRevisionBinder, *workcodec.SignedEnvelope) {
	t.Helper()
	backend := bytes.Join([][]byte{wireBytes(1, []byte((work.ID{14}).String())), wireBytes(9, []byte(f.portName))}, nil)
	route := bytes.Join([][]byte{
		wireBytes(1, []byte(runtimeFixtureResource.String())), wireBytes(2, []byte((work.ID{15}).String())),
		wireBytes(3, []byte("app.example.test")), wireNumber(4, f.profile), wireBytes(6, backend),
		wireBytes(7, []byte(f.namespace)), wireBytes(8, []byte(f.gateway)), wireBytes(9, []byte(f.gatewayNamespace)),
		wireBytes(12, []byte(f.listener)),
	}, nil)
	wire, target, install := runtimeEnvelope(t, 5, route)
	wire.TargetKind, wire.Role, target.Kind = workcodec.ClusterTarget, workcodec.ClusterConnector, work.RuntimeKubernetes
	digestFixture(t, wire)
	return KubernetesRevisionBinder{Installation: install, Target: target, Namespace: "fixture", Verify: acceptFixtureSignature,
		Routes: KubernetesGatewayRoutes{Profile: runtime.ProfileGateway, GatewayName: "public", GatewayNamespace: "gateway",
			GatewayListener: "https", Listener: "https"}}, wire
}

func signedGatewayRoute() gatewayRouteFields {
	return gatewayRouteFields{namespace: "fixture", gateway: "public", gatewayNamespace: "gateway", listener: "https",
		portName: "http", profile: 3}
}

// T-KR8 and T-KR9: the connector binds a Gateway route only when every signed
// Gateway value equals its approved setting and the session can route.
func TestKubernetesGatewayRouteBinding(t *testing.T) {
	binder, wire := gatewayRouteEnvelope(t, signedGatewayRoute())
	envelope, err := binder.Bind(t.Context(), wire)
	if err != nil {
		t.Fatal(err)
	}
	spec := envelope.Action().(runtime.KubernetesRoute).Spec()
	if spec.Ref.ID != runtimeFixtureResource || spec.Placement != (work.ID{14}) || spec.PortName != "http" ||
		spec.Hostname != "app.example.test" || spec.Namespace != "fixture" ||
		spec.Parent != (runtime.KubernetesGatewayParent{Name: "public", Namespace: "gateway", Listener: "https"}) {
		t.Fatalf("incorrect Gateway route projection: %+v", spec)
	}
	for name, change := range map[string]func(*gatewayRouteFields){
		"namespace":         func(f *gatewayRouteFields) { f.namespace = "other" },
		"Gateway":           func(f *gatewayRouteFields) { f.gateway = "private" },
		"Gateway namespace": func(f *gatewayRouteFields) { f.gatewayNamespace = "operator" },
		"listener":          func(f *gatewayRouteFields) { f.listener = "http" },
		"edge profile":      func(f *gatewayRouteFields) { f.profile = 1 },
		"ingress profile":   func(f *gatewayRouteFields) { f.profile = 4 },
	} {
		fields := signedGatewayRoute()
		change(&fields)
		binder, wire := gatewayRouteEnvelope(t, fields)
		if _, err := binder.Bind(t.Context(), wire); !errors.Is(err, workcodec.ErrWorkDenied) {
			t.Errorf("%s mismatch bound: %v", name, err)
		}
	}
	for name, change := range map[string]func(*KubernetesGatewayRoutes){
		"ingress connector":       func(r *KubernetesGatewayRoutes) { r.Profile = runtime.ProfileIngress },
		"no route setting":        func(r *KubernetesGatewayRoutes) { *r = KubernetesGatewayRoutes{} },
		"plan listener differs":   func(r *KubernetesGatewayRoutes) { r.GatewayListener = "other" },
		"no approved plan listen": func(r *KubernetesGatewayRoutes) { r.GatewayListener = "" },
	} {
		binder, wire := gatewayRouteEnvelope(t, signedGatewayRoute())
		change(&binder.Routes)
		if binder.Routes.Accepts() {
			t.Errorf("%s: the session would agree kubernetes-gateway-route", name)
		}
		if _, err := binder.Bind(t.Context(), wire); !errors.Is(err, workcodec.ErrWorkDenied) {
			t.Errorf("%s: route bound: %v", name, err)
		}
	}
}

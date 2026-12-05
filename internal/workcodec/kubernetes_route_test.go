package workcodec

import (
	"errors"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
)

func kubernetesRouteInput() (*agentv1.WorkInput, work.ResourceRef) {
	resource := work.ResourceRef{ID: work.ID{0x52}, Generation: 3, Fence: 25}
	return &agentv1.WorkInput{Action: &agentv1.WorkInput_ApplyRoute{ApplyRoute: &agentv1.ApplyRoute{
		RouteId: resource.ID.String(), GroupId: work.ID{0x47}.String(), Host: "app.example.test",
		Profile:   agentv1.RouteProfile_ROUTE_PROFILE_GATEWAY,
		Namespace: "apps", GatewayName: "public", GatewayNamespace: "gateway", GatewayListener: "https",
		Backends: []*agentv1.BackendEndpoint{{Uid: work.ID{0x50}.String(), PortName: "http"}},
	}}}, resource
}

// T-KR13: the connector accepts only the Gateway shape, and the edge decoder
// refuses the Gateway-only fields.
func TestKubernetesRouteDecoderShape(t *testing.T) {
	input, resource := kubernetesRouteInput()
	route, err := DecodeKubernetesRoute(input, resource)
	if err != nil || route.Placement != (work.ID{0x50}) || route.PortName != "http" || route.Group != (work.ID{0x47}) ||
		route.Hostname != "app.example.test" || route.GatewayListener != "https" || route.Namespace != "apps" ||
		route.GatewayName != "public" || route.GatewayNamespace != "gateway" || route.Remove {
		t.Fatalf("valid Gateway route: %+v %v", route, err)
	}
	removal := proto.Clone(input).(*agentv1.WorkInput)
	removal.GetApplyRoute().Remove, removal.GetApplyRoute().Backends = true, nil
	if route, err := DecodeKubernetesRoute(removal, resource); err != nil || !route.Remove || route.Placement != (work.ID{}) {
		t.Fatalf("Gateway route removal: %+v %v", route, err)
	}
	for name, change := range map[string]func(*agentv1.ApplyRoute){
		"edge profile":          func(r *agentv1.ApplyRoute) { r.Profile = agentv1.RouteProfile_ROUTE_PROFILE_EDGE },
		"ingress profile":       func(r *agentv1.ApplyRoute) { r.Profile = agentv1.RouteProfile_ROUTE_PROFILE_INGRESS },
		"other route":           func(r *agentv1.ApplyRoute) { r.RouteId = work.ID{0x53}.String() },
		"no listener":           func(r *agentv1.ApplyRoute) { r.GatewayListener = "" },
		"no Gateway":            func(r *agentv1.ApplyRoute) { r.GatewayName = "" },
		"no Gateway namespace":  func(r *agentv1.ApplyRoute) { r.GatewayNamespace = "" },
		"no namespace":          func(r *agentv1.ApplyRoute) { r.Namespace = "" },
		"uppercase namespace":   func(r *agentv1.ApplyRoute) { r.Namespace = "Apps" },
		"TLS secret":            func(r *agentv1.ApplyRoute) { r.TlsSecretName = "tls" },
		"transition digest":     func(r *agentv1.ApplyRoute) { r.ExpectedRouteTransitionDigest = make([]byte, 32) },
		"no backend":            func(r *agentv1.ApplyRoute) { r.Backends = nil },
		"two backends":          func(r *agentv1.ApplyRoute) { r.Backends = append(r.Backends, r.Backends[0]) },
		"removal with backend":  func(r *agentv1.ApplyRoute) { r.Remove = true },
		"no port name":          func(r *agentv1.ApplyRoute) { r.Backends[0].PortName = "" },
		"long port name":        func(r *agentv1.ApplyRoute) { r.Backends[0].PortName = strings.Repeat("a", 16) },
		"double hyphen":         func(r *agentv1.ApplyRoute) { r.Backends[0].PortName = "a--b" },
		"port number":           func(r *agentv1.ApplyRoute) { r.Backends[0].Port = 8080 },
		"private address":       func(r *agentv1.ApplyRoute) { r.Backends[0].PrivateAddress = "10.0.0.1" },
		"service name":          func(r *agentv1.ApplyRoute) { r.Backends[0].ServiceName = "other" },
		"bound revision":        func(r *agentv1.ApplyRoute) { r.Backends[0].RevisionId = work.ID{1}.String() },
		"non-canonical backend": func(r *agentv1.ApplyRoute) { r.Backends[0].Uid = strings.ToUpper(work.ID{0xab}.String()) },
		"wildcard host":         func(r *agentv1.ApplyRoute) { r.Host = "*.example.test" },
		"no group":              func(r *agentv1.ApplyRoute) { r.GroupId = "" },
	} {
		changed := proto.Clone(input).(*agentv1.WorkInput)
		change(changed.GetApplyRoute())
		if _, err := DecodeKubernetesRoute(changed, resource); !errors.Is(err, ErrWorkDenied) {
			t.Errorf("%s: accepted %v", name, err)
		}
	}
	edge := proto.Clone(input).(*agentv1.WorkInput)
	edge.GetApplyRoute().Profile = agentv1.RouteProfile_ROUTE_PROFILE_EDGE
	edge.GetApplyRoute().Namespace, edge.GetApplyRoute().GatewayName, edge.GetApplyRoute().GatewayNamespace = "", "", ""
	edge.GetApplyRoute().Backends = []*agentv1.BackendEndpoint{{Uid: work.ID{0x50}.String(), PrivateAddress: "10.0.0.1", Port: 8080}}
	for name, change := range map[string]func(*agentv1.ApplyRoute){
		"listener":  func(r *agentv1.ApplyRoute) { r.GatewayListener = "https" },
		"port name": func(r *agentv1.ApplyRoute) { r.Backends[0].PortName = "http" },
	} {
		changed := proto.Clone(edge).(*agentv1.WorkInput)
		change(changed.GetApplyRoute())
		if _, err := DecodeEdgeRoute(changed, resource); err == nil {
			t.Errorf("edge route with Gateway %s accepted", name)
		}
	}
}

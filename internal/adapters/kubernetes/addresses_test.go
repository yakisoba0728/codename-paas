package kubernetes

import (
	"net/netip"
	"slices"
	"testing"

	networking "k8s.io/api/networking/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	gateway "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/codename-dev/codename/internal/ports/runtime"
)

func TestOriginAddressEvidence(t *testing.T) {
	metadata := meta.ObjectMeta{Name: "route", Namespace: "fixture", UID: "id", Generation: 3}
	validV4 := netip.MustParseAddr("8.8.8.8")
	validV6 := netip.MustParseAddr("2606:4700::1111")
	addresses := []string{
		validV6.String(), "::ffff:8.8.8.8", validV4.String(), "route.example",
		"192.168.0.1", "100.64.0.1", "169.254.169.254", "198.51.100.1", "fe80::1%eth0",
	}
	gw := &gateway.Gateway{ObjectMeta: metadata}
	ingress := &networking.Ingress{ObjectMeta: metadata}
	for _, address := range addresses {
		gw.Status.Addresses = append(gw.Status.Addresses, gateway.GatewayStatusAddress{Value: address})
		ingress.Status.LoadBalancer.Ingress = append(ingress.Status.LoadBalancer.Ingress,
			networking.IngressLoadBalancerIngress{IP: address})
	}
	gw.Status.Addresses = append(gw.Status.Addresses, gateway.GatewayStatusAddress{
		Type: new(gateway.HostnameAddressType), Value: "1.1.1.1",
	})
	ingress.Status.LoadBalancer.Ingress = append(ingress.Status.LoadBalancer.Ingress,
		networking.IngressLoadBalancerIngress{Hostname: "1.1.1.1"})
	for _, check := range []struct {
		result  *runtime.RouteAddressEvidence
		profile runtime.RouteProfile
	}{
		{gatewayAddresses(gw), runtime.RouteProfileGateway},
		{ingressAddresses(ingress), runtime.RouteProfileIngress},
	} {
		if check.result == nil || !slices.Equal(check.result.PublicIPs, []netip.Addr{validV4, validV6}) ||
			check.result.ResourceUID != "id" || check.result.Namespace != "fixture" || check.result.Name != "route" ||
			check.result.ObservedGeneration != 3 || check.result.Profile != check.profile {
			t.Fatalf("unexpected address evidence: %+v", check.result)
		}
	}
	if result := publicAddresses(gw, runtime.RouteProfileGateway, []string{"localhost", "10.0.0.1"}); result != nil {
		t.Fatalf("prohibited address produced evidence: %+v", result)
	}
}

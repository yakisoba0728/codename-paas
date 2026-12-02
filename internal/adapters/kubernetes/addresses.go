package kubernetes

import (
	"net/netip"
	"slices"

	networking "k8s.io/api/networking/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	gateway "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

func gatewayAddresses(gw *gateway.Gateway) *runtime.RouteAddressEvidence {
	values := make([]string, 0, len(gw.Status.Addresses))
	for _, entry := range gw.Status.Addresses {
		if entry.Type == nil || *entry.Type == gateway.IPAddressType {
			values = append(values, entry.Value)
		}
	}
	return publicAddresses(gw, runtime.RouteProfileGateway, values)
}

func ingressAddresses(ingress *networking.Ingress) *runtime.RouteAddressEvidence {
	values := make([]string, 0, len(ingress.Status.LoadBalancer.Ingress))
	for _, entry := range ingress.Status.LoadBalancer.Ingress {
		values = append(values, entry.IP)
	}
	return publicAddresses(ingress, runtime.RouteProfileIngress, values)
}

func publicAddresses(object meta.Object, profile runtime.RouteProfile, values []string) *runtime.RouteAddressEvidence {
	generation := object.GetGeneration()
	if len(values) == 0 || object.GetUID() == "" || generation <= 0 {
		return nil
	}
	var addresses []netip.Addr
	for _, value := range values {
		if ip := originIP(value); ip.IsValid() {
			addresses = append(addresses, ip)
		}
	}
	if len(addresses) == 0 {
		return nil
	}
	slices.SortFunc(addresses, netip.Addr.Compare)
	return &runtime.RouteAddressEvidence{
		Profile: profile, Namespace: object.GetNamespace(), Name: object.GetName(), ResourceUID: string(object.GetUID()),
		ObservedGeneration: work.Generation(generation), PublicIPs: slices.Compact(addresses),
	}
}

var specialUseOrigins = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("168.63.129.16/32"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

var globalUnicastIPv6 = netip.MustParsePrefix("2000::/3")

func originIP(value string) netip.Addr {
	address, err := netip.ParseAddr(value)
	if err != nil || address.Zone() != "" {
		return netip.Addr{}
	}
	address = address.Unmap()
	if !address.IsGlobalUnicast() || address.IsPrivate() ||
		(address.Is6() && !globalUnicastIPv6.Contains(address)) ||
		slices.ContainsFunc(specialUseOrigins, func(prefix netip.Prefix) bool { return prefix.Contains(address) }) {
		return netip.Addr{}
	}
	return address
}

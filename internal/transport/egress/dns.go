package egress

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports/outbound"
)

// DNSResolver uses an installation-approved resolver or authoritative server.
// The query name can never select the socket destination.
func DNSResolver(server netip.Addr) (*net.Resolver, error) {
	if !outbound.PublicEgressIP(server) || server.Is4In6() || server.Zone() != "" {
		return nil, errcode.REQ006
	}
	address := netip.AddrPortFrom(server, 53).String()
	return &net.Resolver{PreferGo: true, StrictErrors: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		if network != "udp" && network != "tcp" {
			return nil, errcode.REQ006
		}
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, address)
	}}, nil
}

// AuthoritativeTXT discovers the closest delegated zone and queries its
// public name servers directly, with socket destinations pinned to public IPs.
type AuthoritativeTXT struct{ Recursive *net.Resolver }

func (a AuthoritativeTXT) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if a.Recursive == nil {
		return nil, errcode.ROUTE002
	}
	host, ok := strings.CutPrefix(name, "_codename-verify.")
	if !ok || !strings.HasSuffix(host, ".") {
		return nil, errcode.ROUTE002
	}
	for zone := host; strings.Count(zone, ".") > 1; {
		servers, err := a.Recursive.LookupNS(ctx, zone)
		if err == nil && len(servers) != 0 {
			return a.queryServers(ctx, name, servers)
		}
		var dns *net.DNSError
		if !errors.As(err, &dns) || !dns.IsNotFound {
			return nil, errcode.ROUTE002
		}
		_, zone, _ = strings.Cut(zone, ".")
	}
	return nil, errcode.ROUTE002
}

func (a AuthoritativeTXT) queryServers(ctx context.Context, query string, servers []*net.NS) ([]string, error) {
	for _, ns := range servers[:min(4, len(servers))] {
		ips, err := a.Recursive.LookupNetIP(ctx, "ip", ns.Host)
		if err != nil {
			continue
		}
		for _, ip := range ips[:min(4, len(ips))] {
			resolver, err := DNSResolver(ip.Unmap())
			if err != nil {
				continue
			}
			txt, err := resolver.LookupTXT(ctx, query)
			if err == nil {
				return txt, nil
			}
		}
	}
	return nil, errcode.ROUTE002
}

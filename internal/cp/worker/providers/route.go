package providers

import (
	"context"
	"net/netip"

	"github.com/codename-dev/codename/internal/domain/providers"
	"github.com/codename-dev/codename/internal/domain/routing"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

// TunnelPublication is resolved from approved route, tunnel and connector rows.
type TunnelPublication struct {
	Authority routing.Authority
	Routes    *routing.DockerRoutes
	Tunnel    ports.TunnelProvider
	Remote    ports.ProviderTunnelRef
	Origin    netip.AddrPort
	Version   uint64
	DNS       ports.DNSProvider
	Zone      ports.ZoneRef
}

type TunnelRouteEvidence struct {
	Local  routing.DockerRouteEvidence
	Remote ports.ConfigurationReceipt
	DNS    ports.ProviderRecordRef
}

func (p TunnelPublication) Apply(ctx context.Context, spec routing.RouteSpec, last routing.DockerRouteEvidence, signed runtime.VerifiedEnvelope) (TunnelRouteEvidence, error) {
	evidence := TunnelRouteEvidence{Local: last}
	if spec.Path != routing.CloudflareTunnel || p.Routes == nil || p.Tunnel == nil || p.Remote == "" || !p.Origin.IsValid() ||
		(p.Zone == (ports.ZoneRef{})) != (p.DNS == nil) {
		return evidence, errcode.TUN001
	}
	local, err := p.Routes.Apply(ctx, p.Authority, spec, last, signed)
	if err != nil {
		return evidence, err
	}
	evidence.Local = local
	host := ports.Hostname(spec.Host)
	evidence.Remote, err = p.Tunnel.ApplyIngress(ctx, p.Remote, ports.IngressIntent{Host: host, Target: p.Origin, Version: p.Version})
	if err != nil {
		return evidence, err
	}
	connection, err := p.Tunnel.Observe(ctx, p.Remote)
	if err != nil {
		return evidence, err
	}
	if !connection.Connected {
		return evidence, errcode.TUN001
	}
	if p.DNS != nil {
		marker, err := providers.DNSOwnerMarker(spec.Installation, spec.Resource.ID)
		if err != nil {
			return evidence, err
		}
		evidence.DNS, err = p.DNS.Reconcile(ctx, p.Zone, ports.OwnedRecordIntent{Proxy: true, Record: ports.ExpectedRecord{
			Zone: p.Zone, Host: host, Type: "CNAME", Value: string(p.Remote) + ".cfargotunnel.com", OwnerMarker: marker,
		}})
		if err != nil {
			return evidence, err
		}
	}
	return evidence, nil
}

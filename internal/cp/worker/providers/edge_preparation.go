package providers

import (
	"context"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

// EdgePreparation configures the approved challenge origin before triggering
// the signed edge route action. The action succeeds after the local TLS probe.
type EdgePreparation struct {
	Tunnel    ports.TunnelProvider
	Reference ports.ProviderTunnelRef
	Ingress   ports.IngressIntent
	ApplyEdge func(context.Context) error
}

func (p EdgePreparation) Prepare(ctx context.Context) error {
	if p.ApplyEdge == nil {
		return errcode.REQ006
	}
	if err := p.Configure(ctx); err != nil {
		return err
	}
	return p.ApplyEdge(ctx)
}

func (p EdgePreparation) Configure(ctx context.Context) error {
	if p.Tunnel == nil || p.Reference == "" || !p.Ingress.HTTP01Target.IsValid() {
		return errcode.REQ006
	}
	connector, err := p.Tunnel.Observe(ctx, p.Reference)
	if err != nil {
		return err
	}
	if !connector.Connected {
		return errcode.TUN001
	}
	_, err = p.Tunnel.ApplyIngress(ctx, p.Reference, p.Ingress)
	return err
}

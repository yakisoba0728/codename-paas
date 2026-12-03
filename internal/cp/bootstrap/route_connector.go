package bootstrap

import (
	"context"

	"github.com/codename-dev/codename/internal/adapters/cloudflare"
	providerWorker "github.com/codename-dev/codename/internal/cp/worker/providers"
	"github.com/codename-dev/codename/internal/domain/providers"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/egress/probe"
)

type CloudflareRouteConnector struct {
	// Open binds a single approved provider account, tunnel, version and host set.
	Open func(context.Context, ports.ApprovedStepRef, ports.RouteNetworkWork, ports.ProviderTunnelRef, bool) (*cloudflare.Tunnel, func(), error)
}

var _ RouteConnector = CloudflareRouteConnector{}

func (c CloudflareRouteConnector) PrepareIngress(ctx context.Context, step ports.ApprovedStepRef, approved ports.RouteNetworkWork, http01 bool) error {
	ref := approved.NextRemote
	if http01 {
		ref = approved.RemoteTunnel
	}
	intent, err := routeIngressIntent(approved, http01)
	if err != nil {
		return err
	}
	tunnel, closeTunnel, err := c.open(ctx, step, approved, ref, http01)
	if err != nil {
		return err
	}
	defer closeTunnel()
	if http01 {
		return (providerWorker.EdgePreparation{Tunnel: tunnel, Reference: ref, Ingress: intent}).Configure(ctx)
	}
	if _, err := tunnel.ApplyIngress(ctx, ref, intent); err != nil {
		return err
	}
	alive, err := tunnel.Observe(ctx, ref)
	if err != nil {
		return err
	}
	if !alive.Connected {
		return errcode.TUN001
	}
	return nil
}

func (c CloudflareRouteConnector) WithdrawIngress(ctx context.Context, step ports.ApprovedStepRef, approved ports.RouteNetworkWork, discard bool) error {
	ref := approved.RemoteTunnel
	if discard {
		ref = approved.NextRemote
	}
	challenge := !discard && approved.To == "edge"
	intent, err := routeIngressIntent(approved, challenge)
	if err != nil {
		return err
	}
	tunnel, closeTunnel, err := c.open(ctx, step, approved, ref, challenge)
	if err != nil {
		return err
	}
	defer closeTunnel()
	return tunnel.RemoveIngress(ctx, ref, intent)
}

func (CloudflareRouteConnector) ProbePublic(ctx context.Context, _ ports.ApprovedStepRef, approved ports.RouteNetworkWork, _ providers.Exposure) error {
	status, err := probe.PublicHTTPS(ctx, approved.Host, "/")
	if err != nil {
		return err
	}
	if status < 200 || status >= 400 {
		return errcode.ROUTE002
	}
	return nil
}

func (c CloudflareRouteConnector) open(ctx context.Context, step ports.ApprovedStepRef, w ports.RouteNetworkWork, ref ports.ProviderTunnelRef,
	http01 bool) (*cloudflare.Tunnel, func(), error) {
	if c.Open == nil || ref == "" {
		return nil, nil, errcode.TUN001
	}
	tunnel, closeTunnel, err := c.Open(ctx, step, w, ref, http01)
	if err != nil {
		return nil, nil, err
	}
	if tunnel == nil || closeTunnel == nil {
		return nil, nil, errcode.TUN001
	}
	return tunnel, closeTunnel, nil
}

func routeIngressIntent(w ports.RouteNetworkWork, http01 bool) (ports.IngressIntent, error) {
	tunnel := w.Input.TunnelWork
	if !tunnel.Origin.IsValid() || http01 && !tunnel.HTTP01.IsValid() {
		return ports.IngressIntent{}, errcode.TUN001
	}
	result := ports.IngressIntent{Version: tunnel.Version, Host: ports.Hostname(w.Host), Target: tunnel.Origin}
	if http01 {
		result.HTTP01Target = tunnel.HTTP01
	}
	return result, nil
}

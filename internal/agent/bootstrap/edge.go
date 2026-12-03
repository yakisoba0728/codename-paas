package bootstrap

import (
	"context"
	"net"
	"net/netip"

	"github.com/codename-dev/codename/internal/adapters/network"
	"github.com/codename-dev/codename/internal/adapters/traefik"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/egress"
)

type EdgeRuntimeConfig struct {
	Directory     string                     `json:"directory"`
	Listener      string                     `json:"listener"`
	EntryPoint    string                     `json:"entryPoint"`
	ReservedHosts []runtime.ApprovedHostname `json:"reservedHosts"`
}

func (config RuntimeConfig) openEdge(ctx context.Context) (RuntimeComponents, error) {
	edge := config.Edge
	if edge == nil || config.Target.Kind != work.RuntimeDocker || config.Target.TargetID == (work.ID{}) ||
		config.Target.AgentID == (work.ID{}) || config.Installation == (work.ID{}) {
		return RuntimeComponents{}, errcode.RUN001
	}
	listener, err := netip.ParseAddrPort(edge.Listener)
	if err != nil || !listener.Addr().IsLoopback() || listener.Port() == 0 {
		return RuntimeComponents{}, errcode.RUN002
	}
	probes, err := network.New(privateTCP, publicHTTPS(egress.New()))
	if err != nil {
		return RuntimeComponents{}, errcode.New(errcode.RUN002, err)
	}
	renderer, err := traefik.New(ctx, edge.Directory, func(ctx context.Context, host runtime.ApprovedHostname) (traefik.ProbeResponse, error) {
		status, revision, err := egress.ProbeLocalRoute(ctx, listener, string(host), traefik.RevisionHeader)
		return traefik.ProbeResponse{StatusCode: status, Revision: revision}, err
	}, traefik.Options{
		Target: config.Target, Installation: config.Installation,
		EntryPoint: edge.EntryPoint, ReservedHosts: edge.ReservedHosts,
	})
	if err != nil {
		return RuntimeComponents{}, errcode.New(errcode.RUN002, err)
	}
	return RuntimeComponents{Routes: renderer, Probes: probes}, nil
}

func privateTCP(ctx context.Context, peer netip.AddrPort) error {
	connection, err := (&net.Dialer{}).DialContext(ctx, "tcp", peer.String())
	if err != nil {
		return err
	}
	return connection.Close()
}

func publicHTTPS(client *egress.Client) network.HTTPSProbe {
	return func(ctx context.Context, host runtime.ApprovedHostname, expect runtime.ExpectedService) (runtime.PublicProbe, error) {
		origin := "https://" + string(host)
		approved, err := egress.ApproveDestination(origin)
		if err != nil {
			return runtime.PublicProbe{}, err
		}
		response, err := client.Do(ctx, approved, egress.BoundedRequest{
			Method: "GET", URL: origin + expect.Path, DisableRedirects: true,
		})
		if err != nil {
			return runtime.PublicProbe{}, err
		}

		return runtime.PublicProbe{
			Connectivity: runtime.Connectivity{Reachable: true}, TLSValid: true,
			StatusCode: response.Status,
		}, nil
	}
}

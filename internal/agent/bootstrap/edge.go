package bootstrap

import (
	"context"
	"net/netip"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/adapters/network"
	"github.com/codename-dev/codename/internal/adapters/traefik"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/egress/probe"
)

type EdgeRuntimeConfig struct {
	Directory     string                     `json:"directory"`
	TraefikAPI    string                     `json:"traefikApi"`
	Listener      string                     `json:"listener"`
	EntryPoint    string                     `json:"entryPoint"`
	Peers         []netip.AddrPort           `json:"peers"`
	ACMEResolver  string                     `json:"acmeResolver"`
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
	apiAddress := edge.TraefikAPI
	if apiAddress == "" {
		apiAddress = "127.0.0.1:8080"
	}
	management, err := netip.ParseAddrPort(apiAddress)
	if err != nil || !management.Addr().IsLoopback() || management.Port() == 0 {
		return RuntimeComponents{}, errcode.RUN002
	}
	probes, err := network.New(probe.PrivateTCP, publicHTTPS)
	if err != nil {
		return RuntimeComponents{}, errcode.New(errcode.RUN002, err)
	}
	routeProbe := probe.LocalRoute
	var probeTimeout time.Duration
	if edge.ACMEResolver != "" {
		routeProbe = probe.LocalTLSRoute
		probeTimeout = 2 * time.Minute
	}
	renderer, err := traefik.New(ctx, edge.Directory, func(ctx context.Context, host runtime.ApprovedHostname) (traefik.ProbeResponse, error) {
		status, _, err := routeProbe(ctx, listener, string(host), "")
		if err != nil {
			return traefik.ProbeResponse{}, err
		}
		revision, err := probe.LocalTraefikRevision(ctx, management, string(host))
		return traefik.ProbeResponse{StatusCode: status, Revision: revision}, err
	}, traefik.Options{
		Target: config.Target, Installation: config.Installation,
		BackendProbe: edgeBackendProbe(probes, slices.Clone(edge.Peers)),
		PublicProbe: func(ctx context.Context, host runtime.ApprovedHostname) (traefik.ProbeResponse, error) {
			status, err := probe.PublicHTTPS(ctx, string(host), "/")
			return traefik.ProbeResponse{StatusCode: status}, err
		},
		EntryPoint: edge.EntryPoint, ReservedHosts: edge.ReservedHosts,
		ACMEResolver: edge.ACMEResolver, ProbeTimeout: probeTimeout,
	})
	if err != nil {
		return RuntimeComponents{}, errcode.New(errcode.RUN002, err)
	}
	return RuntimeComponents{Executor: edgeRuntime{renderer: renderer}, Routes: renderer, Probes: probes}, nil
}

func publicHTTPS(ctx context.Context, host runtime.ApprovedHostname, expect runtime.ExpectedService) (runtime.PublicProbe, error) {
	status, err := probe.PublicHTTPS(ctx, string(host), expect.Path)
	return runtime.PublicProbe{
		Connectivity: runtime.Connectivity{Reachable: err == nil}, TLSValid: err == nil, StatusCode: status,
	}, err
}

func edgeBackendProbe(probes runtime.DataPlaneProbe, peers []netip.AddrPort) traefik.BackendProbe {
	return func(ctx context.Context, endpoint runtime.ApprovedEndpoint, path string) (int, error) {
		address, err := netip.ParseAddr(endpoint.Host)
		if err != nil {
			return 0, probe.ErrDestination
		}
		peer := netip.AddrPortFrom(address, endpoint.Port)
		if !slices.Contains(peers, peer) {
			return 0, probe.ErrDestination
		}
		if _, err := probes.ProbePrivate(ctx, endpoint); err != nil {
			return 0, err
		}
		return probe.PrivateHTTP(ctx, peer, path)
	}
}

type edgeRuntime struct {
	renderer *traefik.Renderer
}

func (e edgeRuntime) Capabilities(context.Context, runtime.TargetRef) (runtime.CapabilitySet, error) {
	return runtime.CapabilitySet{}, errcode.RUN001
}

func (e edgeRuntime) Observe(context.Context, runtime.TargetRef, runtime.ResourceRef) (runtime.Observation, error) {
	return runtime.Observation{}, errcode.RUN001
}

func (e edgeRuntime) Apply(ctx context.Context, envelope runtime.VerifiedEnvelope) (runtime.Receipt, error) {
	receipt, err := e.renderer.ApplySigned(ctx, envelope)
	if err != nil {
		return runtime.Receipt{Outcome: runtime.OutcomeUnknown, Code: string(errcode.ROUTE002)}, err
	}
	return runtime.Receipt{Outcome: runtime.OutcomeObserved, Resource: receipt.Resource, ObservedAt: receipt.AppliedAt}, nil
}

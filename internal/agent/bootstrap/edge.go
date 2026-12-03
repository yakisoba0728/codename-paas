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
	PeerRanges    []runtime.EdgePeerRange    `json:"peerRanges"`
	ACMEResolver  string                     `json:"acmeResolver"`
	ReservedHosts []runtime.ApprovedHostname `json:"reservedHosts"`
}

func (config RuntimeConfig) openEdge(ctx context.Context) (RuntimeComponents, error) {
	edge := config.Edge
	if edge == nil || config.Target.Kind != work.RuntimeDocker || config.Target.TargetID == (work.ID{}) ||
		config.Target.AgentID == (work.ID{}) || config.Installation == (work.ID{}) {
		return RuntimeComponents{}, errcode.RUN001
	}
	if slices.ContainsFunc(edge.PeerRanges, func(peer runtime.EdgePeerRange) bool { return !peer.Valid() }) {
		return RuntimeComponents{}, errcode.RUN002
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
		status, revision, err := probe.TraefikRoute(func() (string, error) {
			return probe.LocalTraefikRevision(ctx, management, string(host))
		}, func() (int, error) {
			status, _, err := routeProbe(ctx, listener, string(host), "")
			return status, err
		})
		return traefik.ProbeResponse{StatusCode: status, Revision: revision}, err
	}, traefik.Options{
		Target: config.Target, Installation: config.Installation,
		BackendProbe: edgeBackendProbe(probes, slices.Clone(edge.Peers), slices.Clone(edge.PeerRanges)),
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
	return RuntimeComponents{Executor: edgeRuntime{renderer: renderer, target: config.Target}, Routes: renderer, Probes: probes}, nil
}

func publicHTTPS(ctx context.Context, host runtime.ApprovedHostname, expect runtime.ExpectedService) (runtime.PublicProbe, error) {
	status, err := probe.PublicHTTPS(ctx, string(host), expect.Path)
	return runtime.PublicProbe{
		Connectivity: runtime.Connectivity{Reachable: err == nil}, TLSValid: err == nil, StatusCode: status,
	}, err
}

func edgeBackendProbe(probes runtime.DataPlaneProbe, peers []netip.AddrPort, ranges []runtime.EdgePeerRange) traefik.BackendProbe {
	return func(ctx context.Context, endpoint runtime.ApprovedEndpoint, path string) (int, error) {
		address, err := netip.ParseAddr(endpoint.Host)
		if err != nil {
			return 0, probe.ErrDestination
		}
		peer := netip.AddrPortFrom(address, endpoint.Port)
		if !runtime.EdgePeerAllowed(peers, ranges, peer) {
			return 0, probe.ErrDestination
		}
		if _, err := probes.ProbePrivate(ctx, endpoint); err != nil {
			return 0, err
		}
		return probe.PrivateHTTP(ctx, peer, path)
	}
}

type edgeRuntime struct {
	renderer edgeRenderer
	target   runtime.TargetRef
}

type edgeRenderer interface {
	Observe(context.Context, runtime.ResourceRef) (runtime.RouteObservation, error)
	ApplySigned(context.Context, runtime.VerifiedEnvelope) (runtime.RouteReceipt, error)
}

func (e edgeRuntime) Capabilities(context.Context, runtime.TargetRef) (runtime.CapabilitySet, error) {
	return runtime.CapabilitySet{}, errcode.RUN001
}

func (e edgeRuntime) Observe(ctx context.Context, target runtime.TargetRef, ref runtime.ResourceRef) (runtime.Observation, error) {
	if target != e.target {
		return runtime.Observation{}, errcode.RES001
	}
	route, err := e.renderer.Observe(ctx, ref)
	result := runtime.Observation{Target: target, Resource: route.Resource, Edge: &route, Ready: !route.ReadyAt.IsZero(), ObservedAt: time.Now().UTC()}
	if result.Ready {
		result.Conditions = []work.ResourceCondition{work.ResourceReady, work.ResourceServing}
	}
	return result, err
}

func (e edgeRuntime) Apply(ctx context.Context, envelope runtime.VerifiedEnvelope) (runtime.Receipt, error) {
	receipt, err := e.renderer.ApplySigned(ctx, envelope)
	if err != nil {
		return runtime.Receipt{Outcome: runtime.OutcomeUnknown, Code: string(errcode.ROUTE002)}, err
	}
	report := runtime.Receipt{
		Outcome: runtime.OutcomeObserved, Resource: receipt.Resource, ObservedAt: receipt.AppliedAt, PublicReadyAt: receipt.PublicReadyAt,
	}
	if report.PublicReadyAt.IsZero() {
		report.Code = "public-readiness-pending"
	}
	return report, nil
}

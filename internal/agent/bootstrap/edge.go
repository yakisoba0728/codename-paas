package bootstrap

import (
	"cmp"
	"context"
	"net/netip"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/adapters/network"
	"github.com/codename-dev/codename/internal/adapters/traefik"
	"github.com/codename-dev/codename/internal/agent/executor"
	"github.com/codename-dev/codename/internal/agent/journal"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/egress/probe"
)

type EdgeRuntimeConfig struct {
	Connector           *EdgeConnectorConfig       `json:"connector,omitempty"`
	TraefikAPI          string                     `json:"traefikApi"`
	Peers               []netip.AddrPort           `json:"peers"`
	PeerRanges          []runtime.EdgePeerRange    `json:"peerRanges"`
	Directory           string                     `json:"directory"`
	Listener            string                     `json:"listener"`
	EntryPoint          string                     `json:"entryPoint"`
	ProbeTimeoutSeconds uint16                     `json:"probeTimeoutSeconds"`
	ACMEResolver        string                     `json:"acmeResolver"`
	ReservedHosts       []runtime.ApprovedHostname `json:"reservedHosts"`
	Tunnel              *TunnelEdgeConfig          `json:"tunnel,omitempty"`
}

type TunnelEdgeConfig struct {
	Directory  string `json:"directory"`
	Listener   string `json:"listener"`
	EntryPoint string `json:"entryPoint"`
	TraefikAPI string `json:"traefikApi"`
}

type localRequest func(ctx context.Context, listener netip.AddrPort, host, header string) (int, string, *probe.ServedCertificate, error)

// plainRoute is a local route request without TLS, so it verifies no certificate.
func plainRoute(ctx context.Context, listener netip.AddrPort, host, header string) (int, string, *probe.ServedCertificate, error) {
	status, value, err := probe.LocalRoute(ctx, listener, host, header)
	return status, value, nil, err
}

func loopbackEndpoint(raw string) (netip.AddrPort, error) {
	endpoint, err := netip.ParseAddrPort(raw)
	if err != nil || !endpoint.Addr().IsLoopback() || endpoint.Port() == 0 {
		return netip.AddrPort{}, errcode.RUN002
	}
	return netip.AddrPortFrom(endpoint.Addr().Unmap(), endpoint.Port()), nil
}

func (edge EdgeRuntimeConfig) managementAPI() (netip.AddrPort, error) {
	return loopbackEndpoint(cmp.Or(edge.TraefikAPI, "127.0.0.1:8080"))
}

// routeProbe confirms a route against the Traefik instance that serves listener.
func routeProbe(management, listener netip.AddrPort, request localRequest) traefik.Probe {
	return func(ctx context.Context, host runtime.ApprovedHostname) (traefik.ProbeResponse, error) {
		var served *probe.ServedCertificate
		status, revision, err := probe.TraefikRoute(func() (string, error) {
			return probe.LocalTraefikRevision(ctx, management, string(host))
		}, func() (int, error) {
			status, _, certificate, err := request(ctx, listener, string(host), "")
			served = certificate
			return status, err
		})
		response := traefik.ProbeResponse{StatusCode: status, Revision: revision}
		if served != nil && served.ServerName == string(host) {
			response.Certificate = &runtime.ServingCertificate{LeafSHA256: served.LeafSHA256, NotAfter: served.NotAfter, ServerName: host}
		}
		return response, err
	}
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
	listener, err := loopbackEndpoint(edge.Listener)
	if err != nil {
		return RuntimeComponents{}, err
	}
	management, err := edge.managementAPI()
	if err != nil {
		return RuntimeComponents{}, err
	}
	probes, err := network.New(probe.PrivateTCP, publicHTTPS)
	if err != nil {
		return RuntimeComponents{}, errcode.New(errcode.RUN002, err)
	}
	request := localRequest(plainRoute)
	var probeTimeout time.Duration
	if edge.ProbeTimeoutSeconds > 120 {
		return RuntimeComponents{}, errcode.RUN002
	}
	if edge.ACMEResolver != "" {
		request = probe.LocalTLSRouteCertificate
		probeTimeout = 2 * time.Minute
	}
	if edge.ProbeTimeoutSeconds > 0 {
		probeTimeout = time.Duration(edge.ProbeTimeoutSeconds) * time.Second
	}
	renderer, err := traefik.New(ctx, edge.Directory, routeProbe(management, listener, request), traefik.Options{
		Target: config.Target, Installation: config.Installation,
		BackendProbe:   edgeBackendProbe(probes, slices.Clone(edge.Peers), slices.Clone(edge.PeerRanges)),
		LoadedBackends: edgeLoadedBackends(management), PublicProbe: edgePublicProbe,
		EntryPoint: edge.EntryPoint, ReservedHosts: edge.ReservedHosts,
		ACMEResolver: edge.ACMEResolver, ProbeTimeout: probeTimeout,
	})
	if err != nil {
		return RuntimeComponents{}, errcode.New(errcode.RUN002, err)
	}
	return config.openEdgeExecution(ctx, renderer, probes, probeTimeout)
}

func (config RuntimeConfig) openEdgeExecution(ctx context.Context, renderer *traefik.Renderer,
	probes runtime.DataPlaneProbe, probeTimeout time.Duration) (RuntimeComponents, error) {
	edge := config.Edge
	var err error
	components := RuntimeComponents{Executor: edgeRuntime{renderer: renderer, target: config.Target}, Routes: renderer, Probes: probes}
	components.connector, err = config.openEdgeConnector()
	if err != nil {
		return RuntimeComponents{}, err
	}
	var connector *traefik.Renderer
	if edge.Tunnel != nil {
		connector, err = config.openTunnelRenderer(ctx, probes, probeTimeout)
		if err != nil {
			_ = components.Close()
			return RuntimeComponents{}, errcode.New(errcode.RUN002, err)
		}
		components.TunnelRoutes = connector
	}
	if config.JournalPath != "" {
		components.Journal, err = journal.Open(ctx, config.JournalPath, config.Target.AgentID.String())
		if err != nil {
			_ = components.Close()
			return RuntimeComponents{}, errcode.New(errcode.AGENT002, err)
		}
		if edge.ACMEResolver != "" || connector != nil {
			routes := executor.EdgeRoutes{Target: config.Target}
			if edge.ACMEResolver != "" {
				routes.Renderer = renderer
			}
			if connector != nil {
				routes.Tunnel = connector
			}
			components.Executor = routes
		}
	}
	return components, nil
}

func (config RuntimeConfig) openTunnelRenderer(ctx context.Context, probes runtime.DataPlaneProbe, timeout time.Duration) (*traefik.Renderer, error) {
	edge := config.Edge
	tunnel := edge.Tunnel
	listener, err := loopbackEndpoint(tunnel.Listener)
	if err != nil {
		return nil, err
	}
	// A separate directory is a separate File provider, so its state is read from its own instance.
	management, err := loopbackEndpoint(tunnel.TraefikAPI)
	if err != nil {
		return nil, err
	}
	shared, err := edge.managementAPI()
	if err != nil || management == shared || tunnel.Directory == edge.Directory || tunnel.Listener == edge.Listener {
		return nil, errcode.RUN002
	}
	return traefik.New(ctx, tunnel.Directory, routeProbe(management, listener, plainRoute), traefik.Options{
		Target: config.Target, Installation: config.Installation, EntryPoint: tunnel.EntryPoint,
		ReservedHosts: edge.ReservedHosts, ProbeTimeout: timeout,
		BackendProbe:   edgeBackendProbe(probes, slices.Clone(edge.Peers), slices.Clone(edge.PeerRanges)),
		LoadedBackends: edgeLoadedBackends(management), PublicProbe: edgePublicProbe, ConfirmRolloutPublic: true,
	})
}

func edgePublicProbe(ctx context.Context, host runtime.ApprovedHostname) (traefik.ProbeResponse, error) {
	status, err := probe.PublicHTTPS(ctx, string(host), "/")
	return traefik.ProbeResponse{StatusCode: status}, err
}

func publicHTTPS(ctx context.Context, host runtime.ApprovedHostname, expect runtime.ExpectedService) (runtime.PublicProbe, error) {
	status, served, err := probe.PublicHTTPSCertificate(ctx, string(host), expect.Path)
	result := runtime.PublicProbe{
		Connectivity: runtime.Connectivity{Reachable: err == nil}, TLSValid: err == nil, StatusCode: status,
	}
	if err == nil && served != nil && served.ServerName == string(host) {
		result.Certificate = &runtime.ServingCertificate{LeafSHA256: served.LeafSHA256, NotAfter: served.NotAfter, ServerName: host}
	}
	return result, err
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

func edgeLoadedBackends(management netip.AddrPort) traefik.LoadedBackends {
	return func(ctx context.Context, ref runtime.ResourceRef, host runtime.ApprovedHostname, revision string) ([]string, error) {
		return probe.LocalTraefikBackends(ctx, management, string(host), "route-"+ref.ID.String(), revision)
	}
}

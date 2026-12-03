package bootstrap

import (
	"context"
	"net/netip"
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
	Directory           string                     `json:"directory"`
	Listener            string                     `json:"listener"`
	EntryPoint          string                     `json:"entryPoint"`
	ProbeTimeoutSeconds uint16                     `json:"probeTimeoutSeconds"`
	ACMEResolver        string                     `json:"acmeResolver"`
	ReservedHosts       []runtime.ApprovedHostname `json:"reservedHosts"`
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
	probes, err := network.New(probe.PrivateTCP, publicHTTPS)
	if err != nil {
		return RuntimeComponents{}, errcode.New(errcode.RUN002, err)
	}
	routeProbe := probe.LocalRoute
	var probeTimeout time.Duration
	if edge.ProbeTimeoutSeconds > 120 {
		return RuntimeComponents{}, errcode.RUN002
	}
	if edge.ACMEResolver != "" {
		routeProbe = probe.LocalTLSRoute
		probeTimeout = 2 * time.Minute
	}
	if edge.ProbeTimeoutSeconds > 0 {
		probeTimeout = time.Duration(edge.ProbeTimeoutSeconds) * time.Second
	}
	renderer, err := traefik.New(ctx, edge.Directory, func(ctx context.Context, host runtime.ApprovedHostname) (traefik.ProbeResponse, error) {
		status, revision, err := routeProbe(ctx, listener, string(host), traefik.RevisionHeader)
		return traefik.ProbeResponse{StatusCode: status, Revision: revision}, err
	}, traefik.Options{
		Target: config.Target, Installation: config.Installation,
		EntryPoint: edge.EntryPoint, ReservedHosts: edge.ReservedHosts,
		ACMEResolver: edge.ACMEResolver, ProbeTimeout: probeTimeout,
	})
	if err != nil {
		return RuntimeComponents{}, errcode.New(errcode.RUN002, err)
	}
	components := RuntimeComponents{Routes: renderer, Probes: probes}
	if config.JournalPath != "" {
		components.Journal, err = journal.Open(ctx, config.JournalPath, config.Target.AgentID.String())
		if err != nil {
			_ = components.Close()
			return RuntimeComponents{}, errcode.New(errcode.AGENT002, err)
		}
		if edge.ACMEResolver != "" {
			components.Executor = executor.EdgeRoutes{Renderer: renderer, Target: config.Target}
		}
	}
	return components, nil
}

func publicHTTPS(ctx context.Context, host runtime.ApprovedHostname, expect runtime.ExpectedService) (runtime.PublicProbe, error) {
	status, err := probe.PublicHTTPS(ctx, string(host), expect.Path)
	if err != nil {
		return runtime.PublicProbe{}, err
	}
	return runtime.PublicProbe{
		Connectivity: runtime.Connectivity{Reachable: true}, TLSValid: true, StatusCode: status,
	}, nil
}

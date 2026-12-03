package bootstrap

import (
	"context"
	"net/netip"

	"github.com/codename-dev/codename/internal/adapters/network"
	"github.com/codename-dev/codename/internal/adapters/traefik"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/egress/probe"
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
	probes, err := network.New(probe.PrivateTCP, publicHTTPS)
	if err != nil {
		return RuntimeComponents{}, errcode.New(errcode.RUN002, err)
	}
	renderer, err := traefik.New(ctx, edge.Directory, func(ctx context.Context, host runtime.ApprovedHostname) (traefik.ProbeResponse, error) {
		status, revision, err := probe.LocalRoute(ctx, listener, string(host), traefik.RevisionHeader)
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

func publicHTTPS(ctx context.Context, host runtime.ApprovedHostname, expect runtime.ExpectedService) (runtime.PublicProbe, error) {
	status, rawRevision, err := probe.PublicHTTPSRevision(ctx, string(host), expect.Path)
	if err != nil {
		return runtime.PublicProbe{}, err
	}
	revision, _ := work.ParseID(rawRevision)
	return runtime.PublicProbe{
		Revision:     revision,
		Connectivity: runtime.Connectivity{Reachable: true}, TLSValid: true, StatusCode: status,
	}, nil
}

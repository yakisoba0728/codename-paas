//go:build linux

package bootstrap

import (
	"context"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"time"

	"github.com/codename-dev/codename/internal/adapters/docker"
	"github.com/codename-dev/codename/internal/agent/secretfiles"
	"github.com/codename-dev/codename/internal/platform/config"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/egress/probe"
	"github.com/codename-dev/codename/internal/workcodec"
)

func (runtimeConfig RuntimeConfig) openEdgeConnector() (*edgeConnector, error) {
	connector := runtimeConfig.Edge.Connector
	if connector == nil {
		return nil, nil
	}
	if connector.Group == (work.ID{}) || connector.Server == (work.ID{}) || os.Geteuid() == 0 {
		return nil, errcode.REQ006
	}
	public, err := hex.DecodeString(connector.SealingPublicKey)
	if err != nil || len(public) != 32 {
		return nil, errcode.REQ006
	}
	raw, err := config.ReadPrivate(connector.SealingKeyFile)
	if err != nil {
		return nil, errcode.REQ006
	}
	defer clear(raw)
	key, err := secretfiles.ParseConnectorKey([32]byte(public), raw)
	if err != nil {
		return nil, errcode.REQ006
	}
	engine := docker.CloudflaredConfig{Socket: runtimeConfig.DockerSocket, Network: connector.Network, TokenDirectory: connector.TokenDirectory}
	return &edgeConnector{target: runtimeConfig.Target, installation: runtimeConfig.Installation, group: connector.Group, key: key,
		apply: func(ctx context.Context, verified runtime.VerifiedEnvelope, action workcodec.TunnelConnectorAction, token secretvalue.Value) ([]runtime.TunnelConnectorObservation, error) {
			return applyEdgeConnector(ctx, engine, connector.Server, verified, action, token, probe.CloudflaredConnectorID, stageConnectorToken)
		}}, nil
}

func applyEdgeConnector(ctx context.Context, config docker.CloudflaredConfig, server work.ID, verified runtime.VerifiedEnvelope,
	action workcodec.TunnelConnectorAction, token secretvalue.Value, ready func(context.Context, netip.AddrPort) (string, error), stage connectorTokenStage) ([]runtime.TunnelConnectorObservation, error) {
	engine, err := docker.OpenCloudflared(config, ready)
	if err != nil {
		return nil, err
	}
	defer func() { _ = engine.Close() }()
	if err := engine.Check(ctx); err != nil {
		return nil, err
	}
	key := verified.Key()
	scope := docker.CloudflaredScope{
		Installation: key.InstallationID, Organization: key.OrganizationID, Server: server,
		Group: action.Group, Tunnel: action.Resource().ID,
	}
	if action.Kind() == work.ActionRetireTunnelConnector {
		return nil, engine.Stop(ctx, scope, action.Version)
	}
	if err := engine.Start(ctx, scope, action.Version, func(ctx context.Context) error {
		return stage(ctx, config.TokenDirectory, scope.Tunnel, action.Version, token)
	}); err != nil {
		return nil, err
	}
	return waitConnectorReadiness(ctx, engine, scope, action.Version)
}

func waitConnectorReadiness(ctx context.Context, engine *docker.Cloudflared, scope docker.CloudflaredScope,
	version work.ID) ([]runtime.TunnelConnectorObservation, error) {
	wait := time.NewTicker(250 * time.Millisecond)
	defer wait.Stop()
	for {
		running, err := engine.ObserveConnectors(ctx, scope, version)
		var pending interface{ Retryable() bool }
		if err == nil || !errors.As(err, &pending) || !pending.Retryable() {
			observations := make([]runtime.TunnelConnectorObservation, 0, len(running))
			for _, item := range running {
				id, err := work.ParseID(item.ID)
				if err != nil {
					return nil, errcode.TUN001
				}
				observations = append(observations, runtime.TunnelConnectorObservation{ID: id, Current: item.Current})
			}
			return observations, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-wait.C:
		}
	}
}

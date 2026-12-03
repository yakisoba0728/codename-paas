//go:build linux

package bootstrap

import (
	"context"
	"net/netip"

	"github.com/codename-dev/codename/internal/adapters/cloudflared"
	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

type cloudflaredEdge struct {
	Organization, Group, Server     ports.ID
	Socket, Network, TokenDirectory string
	Origin                          netip.Addr
}

type cloudflaredRuntime struct {
	store        *postgres.Store
	keys         *secrets.StorageKeyring
	agent        cloudflared.Agent
	installation ports.ID
	edge         cloudflaredEdge
}

func (r cloudflaredRuntime) Accepts(org, group ports.ID) bool {
	return org == r.edge.Organization && group == r.edge.Group
}

func (r cloudflaredRuntime) Check(ctx context.Context, step ports.ApprovedStepRef, work postgres.TunnelWork) error {
	if err := r.checkTarget(ctx, step, work); err != nil {
		return err
	}
	_, err := r.agent.Run(ctx, r.request(agentwire.CloudflaredCheck, work))
	return err
}

func (r cloudflaredRuntime) checkTarget(ctx context.Context, step ports.ApprovedStepRef, work postgres.TunnelWork) error {
	if !r.Accepts(work.Organization, work.Group) || step.Key.OrganizationID != r.edge.Organization {
		return errcode.TUN001
	}
	server, err := r.store.TunnelConnectorTarget(ctx, step.Fence, work)
	if err != nil {
		return err
	}
	if server != r.edge.Server {
		return errcode.TUN001
	}
	return nil
}

func (r cloudflaredRuntime) request(action string, work postgres.TunnelWork) agentwire.CloudflaredRequest {
	return agentwire.CloudflaredRequest{Action: action, Socket: r.edge.Socket, Network: r.edge.Network, TokenDirectory: r.edge.TokenDirectory,
		Installation: r.installation, Organization: r.edge.Organization, Server: r.edge.Server,
		Group: r.edge.Group, Tunnel: work.Tunnel, Version: work.Connector}
}

func (r cloudflaredRuntime) Ensure(ctx context.Context, step ports.ApprovedStepRef, work postgres.TunnelWork) (TunnelConnectorState, error) {
	if err := r.checkTarget(ctx, step, work); err != nil {
		return TunnelConnectorState{}, err
	}
	ref, cipher, err := r.store.TunnelConnectorCredential(ctx, step.Fence, work)
	if err != nil {
		return TunnelConnectorState{}, err
	}
	var response agentwire.CloudflaredResponse
	var effectErr error
	scope := model.ScopeRef{InstallationID: r.installation, OrganizationID: r.edge.Organization}
	if err := r.keys.WithProviderVersion(scope, ref, cipher, func(token secretvalue.Value) error {
		effectErr = token.Reveal(func(value []byte) error {
			request := r.request(agentwire.CloudflaredEnsure, work)
			request.Version = ref.VersionID
			request.Token = value
			response, effectErr = r.agent.Run(ctx, request)
			return effectErr
		})
		return nil
	}); err != nil {
		return TunnelConnectorState{}, err
	}
	if effectErr != nil || response.Pending {
		return TunnelConnectorState{}, pendingTunnel{}
	}
	var state TunnelConnectorState
	for _, item := range response.Connectors {
		connector := TunnelConnector{ID: item.ID, Origin: r.edge.Origin}
		if item.Current {
			state.Current = append(state.Current, connector)
		} else {
			state.Previous = append(state.Previous, connector)
		}
	}
	return state, nil
}

func (r cloudflaredRuntime) RetirePrevious(ctx context.Context, step ports.ApprovedStepRef, work postgres.TunnelWork) error {
	if err := r.checkTarget(ctx, step, work); err != nil {
		return err
	}
	_, err := r.agent.Run(ctx, r.request(agentwire.CloudflaredKeep, work))
	if err != nil {
		return pendingTunnel{}
	}
	return nil
}

func (r cloudflaredRuntime) Stop(ctx context.Context, step ports.ApprovedStepRef, work postgres.TunnelWork) error {
	if err := r.checkTarget(ctx, step, work); err != nil {
		return err
	}
	_, err := r.agent.Run(ctx, r.request(agentwire.CloudflaredStop, work))
	if err != nil {
		return pendingTunnel{}
	}
	return nil
}

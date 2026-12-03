package bootstrap

import (
	"context"
	"encoding/hex"

	"github.com/codename-dev/codename/internal/adapters/cloudflare"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type CloudflareRouteAccess struct {
	Installation work.ID
	Egress       ports.Egress
	Credentials  ports.SecretDelivery
	TunnelRoutes func(context.Context, ports.ApprovedStepRef, ports.RouteNetworkWork, ports.ProviderTunnelRef, bool) (cloudflare.TunnelBinding, error)
}

func (a CloudflareRouteAccess) OpenDNS(ctx context.Context, step ports.ApprovedStepRef, route ports.RouteNetworkWork) (cloudflare.DNS, func(), error) {
	var zone ports.ZoneRef
	length, err := hex.Decode(zone[:], []byte(route.Input.Zone))
	if err != nil || length != len(zone) || !route.Managed {
		return cloudflare.DNS{}, nil, errcode.DNS001
	}
	client, closeKey, err := a.open(ctx, step, route, zone, route.Input.Zone)
	if err != nil {
		return cloudflare.DNS{}, nil, err
	}
	return client.DNS(), closeKey, nil
}

func (a CloudflareRouteAccess) OpenTunnel(ctx context.Context, step ports.ApprovedStepRef, route ports.RouteNetworkWork,
	ref ports.ProviderTunnelRef, challenge bool) (*cloudflare.Tunnel, func(), error) {
	if a.TunnelRoutes == nil || ref == "" || ref != route.RemoteTunnel && ref != route.NextRemote {
		return nil, nil, errcode.TUN001
	}
	binding, err := a.TunnelRoutes(ctx, step, route, ref, challenge)
	if err != nil {
		return nil, nil, err
	}
	if binding.Ref != ref || work.ID(binding.Group) != route.Group {
		return nil, nil, errcode.TUN001
	}
	client, closeKey, err := a.open(ctx, step, route, ports.ZoneRef{}, "")
	if err != nil {
		return nil, nil, err
	}
	tunnel, err := client.Tunnel(binding, cloudflare.Rotation{})
	if err != nil {
		closeKey()
		return nil, nil, err
	}
	return tunnel, closeKey, nil
}

func (a CloudflareRouteAccess) open(ctx context.Context, step ports.ApprovedStepRef, route ports.RouteNetworkWork,
	zone ports.ZoneRef, zoneID string) (*cloudflare.Client, func(), error) {
	if a.Credentials == nil || a.Egress == nil || step.Key != step.Fence.Key ||
		step.Key.OperationID != route.Completion.Operation || step.Key.OrganizationID != route.Completion.Organization {
		return nil, nil, errcode.SECRET001
	}
	account := ports.ProviderAccountRef(route.Account)
	var token secretvalue.Value
	err := a.Credentials.WithProviderCredential(ctx, ports.VerifiedProviderAction{
		Step: step, Account: account, Secret: route.Input.Credential,
	}, func(accept ports.CredentialSink) error {
		return accept(func(raw []byte) error {
			token = secretvalue.New(raw)
			return nil
		})
	})
	if err != nil {
		token.Destroy()
		return nil, nil, err
	}
	client, err := cloudflare.New(a.Egress, cloudflare.Scope{InstallationID: a.Installation, Account: account,
		Zone: zone, AccountID: route.ProviderAccount, ZoneID: zoneID}, token)
	if err != nil {
		token.Destroy()
		return nil, nil, err
	}
	return client, token.Destroy, nil
}

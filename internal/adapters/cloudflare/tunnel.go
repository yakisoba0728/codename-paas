package cloudflare

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/ports"
)

type IngressRoute struct {
	Host         ports.Hostname
	Target       netip.AddrPort
	HTTP01Target netip.AddrPort
}

type TunnelBinding struct {
	Group  ports.PlacementGroupRef
	Owner  ports.OwnerProof
	Ref    ports.ProviderTunnelRef
	Routes []IngressRoute
}

type Tunnel struct {
	client   *Client
	mu       sync.Mutex
	binding  TunnelBinding
	rotation Rotation
}

var _ ports.TunnelProvider = (*Tunnel)(nil)

func (c *Client) Tunnel(binding TunnelBinding, rotation Rotation) (*Tunnel, error) {
	if binding.Group == (ports.PlacementGroupRef{}) || binding.Owner.InstallationID != c.scope.InstallationID ||
		binding.Owner.Marker == "" || validate.Text(binding.Owner.Marker, 128) != nil ||
		(binding.Ref != "" && validate.UUID(string(binding.Ref)) != nil) {
		return nil, errcode.REQ006
	}
	hosts := make(map[ports.Hostname]bool, len(binding.Routes))
	for _, route := range binding.Routes {
		if !validRoute(route) || hosts[route.Host] {
			return nil, errcode.REQ006
		}
		hosts[route.Host] = true
	}
	binding.Routes = slices.Clone(binding.Routes)
	return &Tunnel{client: c, binding: binding, rotation: rotation}, nil
}

func (t *Tunnel) AccountRef() ports.ProviderAccountRef { return t.client.AccountRef() }

func validRoute(route IngressRoute) bool {
	host, err := validate.DNSName(string(route.Host))
	return err == nil && host == string(route.Host) && validIngressTarget(route.Target) &&
		(route.HTTP01Target == (netip.AddrPort{}) || validIngressTarget(route.HTTP01Target))
}

func validIngressTarget(target netip.AddrPort) bool {
	ip, port := target.Addr(), target.Port()
	return ip.IsPrivate() && !ip.Is4In6() && ip.Zone() == "" && port != 0 && port != 7443 && port != 7444
}

func (t *Tunnel) path() string { return t.client.accountPath() + "/cfd_tunnel" }
func (t *Tunnel) name() string {
	return "codename-" + t.binding.Owner.InstallationID.String() + "-" + ports.ID(t.binding.Group).String()
}

func (t *Tunnel) CheckAccess(ctx context.Context, account ports.ProviderAccountRef) (ports.ScopeReport, error) {
	report := ports.ScopeReport{Account: account}
	_, err := t.CheckScope(ctx, account)
	report.Verified = err == nil
	return report, err
}

func (t *Tunnel) CheckScope(ctx context.Context, account ports.ProviderAccountRef) (TokenScope, error) {
	if account != t.client.scope.Account {
		return TokenScope{}, errcode.PROVIDER001
	}
	report, err := t.checkTunnelPolicy(ctx)
	if err != nil {
		return report, err
	}
	return report, t.client.checkTunnelAccount(ctx)
}

func (c *Client) checkTunnelAccount(ctx context.Context) error {
	var tunnels []tunnelResource
	path := query(c.accountPath()+"/cfd_tunnel", url.Values{"per_page": {"1"}, "is_deleted": {"false"}})
	if err := c.call(ctx, "GET", path, nil, &tunnels); err != nil {
		return err
	}
	if len(tunnels) > 0 && tunnels[0].Account != c.scope.AccountID {
		return errcode.PROVIDER001
	}
	return nil
}

var tunnelPermissions = []string{
	"Cloudflare Tunnel Write", "Cloudflare Tunnel Edit", "Cloudflare One Connectors Write", "Cloudflare One Connector: cloudflared Write",
}

func (t *Tunnel) checkTunnelPolicy(ctx context.Context) (TokenScope, error) {
	return t.client.checkToken(ctx, "com.cloudflare.api.account."+t.client.scope.AccountID, tunnelPermissions)
}

type tunnelResource struct {
	ID        string     `json:"id"`
	Account   string     `json:"account_tag"`
	Name      string     `json:"name"`
	Source    string     `json:"config_src"`
	DeletedAt *time.Time `json:"deleted_at"`
}

func (t *Tunnel) matches(remote tunnelResource) bool {
	return validate.UUID(remote.ID) == nil && remote.Account == t.client.scope.AccountID &&
		remote.Name == t.name() && remote.Source == "cloudflare"
}

func (t *Tunnel) readOwned(ctx context.Context, ref ports.ProviderTunnelRef) (tunnelResource, error) {
	if ref == "" || ref != t.binding.Ref {
		return tunnelResource{}, errcode.PROVIDER001
	}
	if _, err := t.checkTunnelPolicy(ctx); err != nil {
		return tunnelResource{}, err
	}
	var remote tunnelResource
	err := t.client.call(ctx, "GET", t.path()+"/"+string(ref), nil, &remote)
	if err == nil && (remote.ID != string(ref) || !t.matches(remote)) {
		err = errcode.PROVIDER001
	}
	return remote, err
}

type TunnelReceipt struct {
	Ref     ports.ProviderTunnelRef
	Created bool
}

func (t *Tunnel) Ensure(ctx context.Context, group ports.PlacementGroupRef, intent ports.OwnedTunnelIntent) (ports.ProviderTunnelRef, error) {
	receipt, err := t.EnsureBound(ctx, group, intent)
	return receipt.Ref, err
}

func (t *Tunnel) EnsureBound(ctx context.Context, group ports.PlacementGroupRef, intent ports.OwnedTunnelIntent) (TunnelReceipt, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if group != t.binding.Group || intent.Owner != t.binding.Owner || intent.Account != t.client.scope.Account {
		return TunnelReceipt{}, errcode.PROVIDER001
	}
	if t.binding.Ref != "" {
		remote, err := t.readOwned(ctx, t.binding.Ref)
		if err != nil {
			return TunnelReceipt{}, err
		}
		if remote.DeletedAt != nil {
			return TunnelReceipt{}, errcode.TUN001
		}
		return TunnelReceipt{Ref: t.binding.Ref}, nil
	}
	if _, err := t.checkTunnelPolicy(ctx); err != nil {
		return TunnelReceipt{}, err
	}
	var collisions []tunnelResource
	path := query(t.path(), url.Values{"name": {t.name()}, "is_deleted": {"false"}})
	if err := t.client.call(ctx, "GET", path, nil, &collisions); err != nil {
		return TunnelReceipt{}, err
	}
	if len(collisions) > 0 {
		return TunnelReceipt{}, errcode.TUN001
	}
	body, err := json.Marshal(map[string]string{"name": t.name(), "config_src": "cloudflare"})
	if err != nil {
		return TunnelReceipt{}, errcode.REQ006
	}
	var remote tunnelResource
	if err := t.client.call(ctx, "POST", t.path(), body, &remote); err != nil {
		return TunnelReceipt{}, err
	}
	if !t.matches(remote) || remote.DeletedAt != nil {
		return TunnelReceipt{}, &Failure{unknown: true, code: errcode.PROVIDER002}
	}
	t.binding.Ref = ports.ProviderTunnelRef(remote.ID)
	return TunnelReceipt{Ref: t.binding.Ref, Created: true}, nil
}

func (t *Tunnel) DeleteOwned(ctx context.Context, ref ports.ProviderTunnelRef, owner ports.OwnerProof) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.binding.Owner != owner {
		return errcode.PROVIDER001
	}
	remote, err := t.readOwned(ctx, ref)
	if isDeleted(remote, err) {
		return nil
	}
	if err != nil {
		return err
	}
	err = t.client.call(ctx, "DELETE", t.path()+"/"+string(ref), nil, nil)
	if err == nil || notFound(err) || unknown(err) {
		current, checkErr := t.readOwned(ctx, ref)
		if isDeleted(current, checkErr) {
			return nil
		}
		if err == nil {
			return errors.Join(&Failure{unknown: true, code: errcode.PROVIDER002}, checkErr)
		}
	}
	return err
}

func isDeleted(remote tunnelResource, err error) bool {
	return (err == nil && remote.DeletedAt != nil) || notFound(err)
}

type Connector struct {
	ID      string     `json:"client_id"`
	Origin  netip.Addr `json:"origin_ip"`
	Pending bool       `json:"is_pending_reconnect"`
}

func (t *Tunnel) Connections(ctx context.Context, ref ports.ProviderTunnelRef) ([]Connector, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.requireLive(ctx, ref); err != nil {
		return nil, err
	}
	var clients []struct {
		ID          string      `json:"id"`
		Connections []Connector `json:"conns"`
	}
	if err := t.client.call(ctx, "GET", t.path()+"/"+string(ref)+"/connections", nil, &clients); err != nil {
		return nil, err
	}
	var connectors []Connector
	for _, client := range clients {
		for _, conn := range client.Connections {
			if conn.ID != client.ID || validate.UUID(conn.ID) != nil || !conn.Origin.IsValid() {
				return nil, errcode.PROVIDER002
			}
			connectors = append(connectors, conn)
		}
	}
	return connectors, nil
}

var errTunnelDeleted = errors.Join(errcode.TUN001, errors.New("owned Cloudflare tunnel was deleted"))

func (t *Tunnel) requireLive(ctx context.Context, ref ports.ProviderTunnelRef) error {
	remote, err := t.readOwned(ctx, ref)
	if err != nil {
		return err
	}
	if remote.DeletedAt != nil {
		return errTunnelDeleted
	}
	return nil
}

func (t *Tunnel) Observe(ctx context.Context, ref ports.ProviderTunnelRef) (ports.ConnectorObservation, error) {
	connections, err := t.Connections(ctx, ref)
	if err != nil {
		return ports.ConnectorObservation{}, err
	}
	connected := slices.ContainsFunc(connections, func(c Connector) bool { return !c.Pending && validate.UUID(c.ID) == nil })
	return ports.ConnectorObservation{Connected: connected, ObservedAt: time.Now().UTC()}, nil
}

// DisconnectOwned removes connections of the explicitly bound remote tunnel.
func (t *Tunnel) DisconnectOwned(ctx context.Context, ref ports.ProviderTunnelRef, owner ports.OwnerProof, connector string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if owner != t.binding.Owner || (connector != "" && validate.UUID(connector) != nil) {
		return errcode.PROVIDER001
	}
	remote, err := t.readOwned(ctx, ref)
	if isDeleted(remote, err) {
		return nil
	}
	if err != nil {
		return err
	}
	target := t.path() + "/" + string(ref) + "/connections"
	if connector != "" {
		target = query(target, url.Values{"client_id": {connector}})
	}
	err = t.client.call(ctx, "DELETE", target, nil, nil)
	if notFound(err) {
		return nil
	}
	return err
}

func TunnelMissing(err error) bool { return notFound(err) || errors.Is(err, errTunnelDeleted) }

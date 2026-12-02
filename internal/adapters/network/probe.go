// Package network keeps authenticated management and data-path evidence independent.
package network

import (
	"context"
	"errors"
	"net/netip"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

var (
	ErrProbe = errors.New("data path probe failed")
	tailnet  = netip.MustParsePrefix("100.64.0.0/10")
	metadata = netip.MustParseAddr("100.100.100.200")
)

const probeTimeout = 3 * time.Second

// TCPProbe receives a pinned IP and port. The transport enforces destination authorization.
type TCPProbe func(context.Context, netip.AddrPort) error

// HTTPSProbe uses the approved egress policy and verifies the expected service identity.
type HTTPSProbe func(context.Context, runtime.ApprovedHostname, runtime.ExpectedService) (runtime.PublicProbe, error)

type Prober struct {
	tcp   TCPProbe
	https HTTPSProbe
}

var _ runtime.DataPlaneProbe = (*Prober)(nil)

func New(tcp TCPProbe, https HTTPSProbe) (*Prober, error) {
	if tcp == nil || https == nil {
		return nil, errors.New("private and public probe transports are required")
	}
	return &Prober{tcp: tcp, https: https}, nil
}

func (p *Prober) ProbePrivate(ctx context.Context, endpoint runtime.ApprovedEndpoint) (runtime.Connectivity, error) {
	ip, err := netip.ParseAddr(endpoint.Host)
	if err != nil || endpoint.Port == 0 || !privateAddress(ip) {
		return runtime.Connectivity{}, ErrProbe
	}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	err = p.tcp(ctx, netip.AddrPortFrom(ip, endpoint.Port))
	if err == nil {
		err = ctx.Err()
	}
	return runtime.Connectivity{Reachable: err == nil, CheckedAt: time.Now().UTC()}, err
}

func privateAddress(ip netip.Addr) bool {
	return ip.Zone() == "" && !ip.Is4In6() && ip != metadata && (ip.IsPrivate() || tailnet.Contains(ip))
}

func (p *Prober) ProbePublic(ctx context.Context, host runtime.ApprovedHostname, service runtime.ExpectedService) (runtime.PublicProbe, error) {
	if !validHostname(host) || !validService(service) {
		return runtime.PublicProbe{}, ErrProbe
	}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	result, err := p.https(ctx, host, service)
	if err == nil {
		err = ctx.Err()
	}
	result.CheckedAt = time.Now().UTC()
	result.Reachable = err == nil && result.Reachable
	if err == nil && (!result.Reachable || !result.TLSValid || result.StatusCode < 200 || result.StatusCode >= 500) {
		err = ErrProbe
	}
	return result, err
}

func validService(service runtime.ExpectedService) bool {
	ref := service.Resource
	if ref.ID == (runtime.ID{}) || ref.Generation == 0 || ref.Fence == 0 || validate.Text(service.Path, 4096) != nil ||
		!strings.HasPrefix(service.Path, "/") || strings.ContainsAny(service.Path, "\\%#") {
		return false
	}
	target, err := url.ParseRequestURI(service.Path)
	if err != nil || target.IsAbs() || target.RawQuery != "" || target.ForceQuery {
		return false
	}
	return target.Path == path.Clean(target.Path) || target.Path == path.Clean(target.Path)+"/"
}

func validHostname(host runtime.ApprovedHostname) bool {
	name, err := validate.DNSName(string(host))
	_, ipErr := netip.ParseAddr(name)
	return err == nil && name == string(host) && strings.Contains(name, ".") && ipErr != nil
}

// ManagementSession is supplied by the authenticated agent session.
type ManagementSession struct {
	Live       bool
	LastSeen   time.Time
	ValidUntil time.Time
}

type ManagementObservation struct {
	Connected bool
	LastSeen  time.Time
}

func ObserveManagement(session ManagementSession, now time.Time) ManagementObservation {
	return ManagementObservation{
		Connected: session.Live && !session.LastSeen.IsZero() &&
			!session.LastSeen.After(now) && now.Before(session.ValidUntil),
		LastSeen: session.LastSeen,
	}
}

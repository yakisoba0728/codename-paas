// Package network keeps authenticated management and data-path evidence independent.
package network

import (
	"context"
	"errors"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/ports/runtime"
)

var (
	ErrProbe     = errors.New("data path probe failed")
	tailnet      = netip.MustParsePrefix("100.64.0.0/10")
	metadata     = netip.MustParseAddr("100.100.100.200")
	hostnamePart = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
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
	if err == nil && (!result.Reachable || !result.TLSValid || result.StatusCode < 200 || result.StatusCode >= 400) {
		err = ErrProbe
	}
	return result, err
}

func validService(service runtime.ExpectedService) bool {
	ref := service.Resource
	target, err := url.ParseRequestURI(service.Path)
	return ref.ID != (runtime.ID{}) && ref.Generation > 0 && ref.Fence > 0 &&
		err == nil && !target.IsAbs() && strings.HasPrefix(service.Path, "/") &&
		!strings.HasPrefix(service.Path, "//") && !strings.ContainsAny(service.Path, "\\#")
}

func validHostname(host runtime.ApprovedHostname) bool {
	name := string(host)
	if len(name) > 253 || !strings.Contains(name, ".") {
		return false
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if !hostnamePart.MatchString(label) {
			return false
		}
	}
	return true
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

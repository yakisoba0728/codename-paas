// Package network keeps authenticated management and data-path evidence independent.
package network

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

var (
	ErrProbe = errors.New("data path probe failed")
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
	if err != nil || endpoint.Port == 0 || !validate.PrivateBackendIP(ip) {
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

func (p *Prober) ProbePublic(ctx context.Context, host runtime.ApprovedHostname, service runtime.ExpectedService) (runtime.PublicProbe, error) {
	if !validate.ApplicationHostname(string(host)) || !runtime.ValidResource(service.Resource) || !validate.HTTPProbePath(service.Path) {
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
	if err == nil && (!result.Reachable || !result.TLSValid || result.StatusCode < 200 || result.StatusCode >= 500 ||
		(service.Revision != (runtime.ID{}) && result.Revision != service.Revision)) {
		err = ErrProbe
	}
	return result, err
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

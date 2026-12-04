package runtime

import "net/netip"

type RouteWorkBackend struct {
	Server, Revision, Placement, Target ID
	Address                             netip.AddrPort
}

type RouteWorkInput struct {
	Route, Group       ID
	Host, Profile      string
	Remove             bool
	ExpectedTransition Digest
	Backends           []RouteWorkBackend
}

type RouteWorkEncoder func(RouteWorkInput) ([]byte, error)

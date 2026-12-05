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

// KubernetesRouteWorkInput is the Gateway profile ApplyRoute for a cluster
// connector. Namespace and the Gateway values come from one cluster_bindings
// row; the backend is the placement's stable Service, selected by port name.
type KubernetesRouteWorkInput struct {
	Route, Group, Placement                                   ID
	Host, PortName                                            string
	Remove                                                    bool
	Namespace, GatewayName, GatewayNamespace, GatewayListener string
}

type KubernetesRouteWorkEncoder func(KubernetesRouteWorkInput) ([]byte, error)

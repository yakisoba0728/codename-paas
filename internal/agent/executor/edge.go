package executor

import (
	"context"
	"math"
	"net/netip"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

type EdgeRouteBinder struct {
	Target       runtime.TargetRef
	Installation work.ID
	Peers        []netip.AddrPort
	Verify       func(context.Context, string, []byte, []byte) error
}

type edgeRoute struct{ intent runtime.RouteIntent }

func (a edgeRoute) Kind() work.ActionKind         { return work.ActionApplyRoute }
func (a edgeRoute) Resource() runtime.ResourceRef { return a.intent.Resource }
func (a edgeRoute) RouteIntent() runtime.RouteIntent {
	intent := a.intent
	intent.Backends = slices.Clone(intent.Backends)
	return intent
}

func (b EdgeRouteBinder) Bind(ctx context.Context, wire *workcodec.SignedEnvelope) (runtime.VerifiedEnvelope, error) {
	if b.Target.Kind != work.RuntimeDocker {
		return runtime.VerifiedEnvelope{}, workcodec.ErrWorkDenied
	}
	key, err := verifyRuntimeWork(ctx, wire, b.Target, b.Installation, workcodec.ServerTarget, workcodec.EdgeRole, b.Verify)
	if err != nil {
		return runtime.VerifiedEnvelope{}, err
	}
	action, err := b.route(wire)
	if err != nil {
		return runtime.VerifiedEnvelope{}, workcodec.ErrWorkDenied
	}
	return runtime.BindVerifiedEnvelope(key, b.Target, action, work.Digest(wire.WorkDigest))
}

func (b EdgeRouteBinder) route(wire *workcodec.SignedEnvelope) (edgeRoute, error) {
	input := wire.Input.GetApplyRoute()
	if input == nil || input.GetRouteId() != wire.ResourceId || !validate.ApplicationHostname(input.GetHost()) ||
		input.GetProfile() != workcodec.EdgeProfile || input.GetRemove() || len(input.GetBackends()) == 0 ||
		len(input.GetBackends()) > 128 || input.GetNamespace() != "" || input.GetGatewayName() != "" ||
		input.GetGatewayNamespace() != "" || input.GetTlsSecretName() != "" {
		return edgeRoute{}, workcodec.ErrWorkDenied
	}
	id, err := work.ParseID(wire.ResourceId)
	ref := runtime.ResourceRef{ID: id, Generation: work.Generation(wire.ResourceGeneration), Fence: work.ResourceFence(wire.ResourceFence)}
	if err != nil || !runtime.ValidResource(ref) {
		return edgeRoute{}, workcodec.ErrWorkDenied
	}
	intent := runtime.RouteIntent{Resource: ref, Hostname: runtime.ApprovedHostname(input.GetHost())}
	for _, endpoint := range input.GetBackends() {
		ip, err := netip.ParseAddr(endpoint.GetPrivateAddress())
		if err != nil || !validate.PrivateBackendIP(ip) || endpoint.GetPort() == 0 || endpoint.GetPort() > math.MaxUint16 ||
			!slices.Contains(b.Peers, netip.AddrPortFrom(ip, uint16(endpoint.GetPort()))) {
			return edgeRoute{}, workcodec.ErrWorkDenied
		}
		backend := runtime.ApprovedEndpoint{Host: ip.String(), Port: uint16(endpoint.GetPort())}
		if health := endpoint.GetHealth(); health != nil {
			if health.GetKind() != workcodec.HTTPProbe || health.GetPort() > math.MaxUint16 ||
				health.GetHttpSuccessMin() > math.MaxUint16 || health.GetHttpSuccessMax() > math.MaxUint16 ||
				!allowedProbePort(b.Peers, ip, uint16(health.GetPort())) {
				return edgeRoute{}, workcodec.ErrWorkDenied
			}
			backend.Health = runtime.BackendHealth{
				Kind: runtime.ProbeHTTP, Port: uint16(health.GetPort()), Path: health.GetPath(),
				SuccessMin: uint16(health.GetHttpSuccessMin()), SuccessMax: uint16(health.GetHttpSuccessMax()),
				Interval: time.Duration(health.GetIntervalMillis()) * time.Millisecond,
				Timeout:  time.Duration(health.GetTimeoutMillis()) * time.Millisecond, Weak: health.GetWeak(),
			}
		}
		intent.Backends = append(intent.Backends, backend)
	}
	return edgeRoute{intent}, nil
}

func allowedProbePort(peers []netip.AddrPort, ip netip.Addr, port uint16) bool {
	return port == 0 || slices.Contains(peers, netip.AddrPortFrom(ip, port))
}

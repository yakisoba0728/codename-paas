package executor

import (
	"context"
	"math"
	"net/netip"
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
	PeerRanges   []runtime.EdgePeerRange
	Verify       func(context.Context, string, []byte, []byte) error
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

// BindExposure binds the signed edge or tunnel profile used by EdgeRoutes.
func (b EdgeRouteBinder) BindExposure(ctx context.Context, wire *workcodec.SignedEnvelope) (runtime.VerifiedEnvelope, error) {
	if b.Target.Kind != work.RuntimeDocker || wire.GetScope() != workcodec.EnvironmentWorkScope {
		return runtime.VerifiedEnvelope{}, workcodec.ErrWorkDenied
	}
	key, err := verifyRuntimeWork(ctx, wire, b.Target, b.Installation, workcodec.ServerTarget, workcodec.EdgeRole, b.Verify)
	if err != nil {
		return runtime.VerifiedEnvelope{}, err
	}
	id, err := work.ParseID(wire.ResourceId)
	if err != nil {
		return runtime.VerifiedEnvelope{}, workcodec.ErrWorkDenied
	}
	ref := runtime.ResourceRef{ID: id, Generation: work.Generation(wire.ResourceGeneration), Fence: work.ResourceFence(wire.ResourceFence)}
	action, err := workcodec.DecodeEdgeRoute(wire.Input, ref)
	if err != nil {
		return runtime.VerifiedEnvelope{}, err
	}
	for _, endpoint := range action.Intent.Backends {
		ip, err := netip.ParseAddr(endpoint.Host)
		if err != nil || !runtime.EdgePeerAllowed(b.Peers, b.PeerRanges, netip.AddrPortFrom(ip, endpoint.Port)) ||
			(endpoint.Health.Port != 0 && !runtime.EdgePeerAllowed(b.Peers, b.PeerRanges, netip.AddrPortFrom(ip, endpoint.Health.Port))) {
			return runtime.VerifiedEnvelope{}, workcodec.ErrWorkDenied
		}
	}
	return runtime.BindVerifiedEnvelope(key, b.Target, action, work.Digest(wire.WorkDigest))
}

func (b EdgeRouteBinder) route(wire *workcodec.SignedEnvelope) (runtime.EdgeRoute, error) {
	input := wire.Input.GetApplyRoute()
	if input == nil || input.GetRouteId() != wire.ResourceId || !validate.ApplicationHostname(input.GetHost()) ||
		input.GetProfile() != workcodec.EdgeProfile || input.GetRemove() || len(input.GetBackends()) == 0 ||
		len(input.GetBackends()) > 128 || input.GetNamespace() != "" || input.GetGatewayName() != "" ||
		input.GetGatewayNamespace() != "" || input.GetTlsSecretName() != "" {
		return runtime.EdgeRoute{}, workcodec.ErrWorkDenied
	}
	id, err := work.ParseID(wire.ResourceId)
	ref := runtime.ResourceRef{ID: id, Generation: work.Generation(wire.ResourceGeneration), Fence: work.ResourceFence(wire.ResourceFence)}
	if err != nil || !runtime.ValidResource(ref) {
		return runtime.EdgeRoute{}, workcodec.ErrWorkDenied
	}
	intent := runtime.RouteIntent{Resource: ref, Hostname: runtime.ApprovedHostname(input.GetHost())}
	for _, endpoint := range input.GetBackends() {
		ip, err := netip.ParseAddr(endpoint.GetPrivateAddress())
		port, valid := boundedUint16(endpoint.GetPort())
		if err != nil || !validate.PrivateBackendIP(ip) || !valid || port == 0 ||
			!runtime.EdgePeerAllowed(b.Peers, b.PeerRanges, netip.AddrPortFrom(ip, port)) {
			return runtime.EdgeRoute{}, workcodec.ErrWorkDenied
		}
		backend := runtime.ApprovedEndpoint{Host: ip.String(), Port: port}
		if health := endpoint.GetHealth(); health != nil {
			probePort, validPort := boundedUint16(health.GetPort())
			successMin, validMin := boundedUint16(health.GetHttpSuccessMin())
			successMax, validMax := boundedUint16(health.GetHttpSuccessMax())
			if health.GetKind() != workcodec.HTTPProbe || !validPort || !validMin || !validMax ||
				(probePort != 0 && !runtime.EdgePeerAllowed(b.Peers, b.PeerRanges, netip.AddrPortFrom(ip, probePort))) {
				return runtime.EdgeRoute{}, workcodec.ErrWorkDenied
			}
			backend.Health = runtime.BackendHealth{
				Kind: runtime.ProbeHTTP, Port: probePort, Path: health.GetPath(),
				SuccessMin: successMin, SuccessMax: successMax,
				Interval: time.Duration(health.GetIntervalMillis()) * time.Millisecond,
				Timeout:  time.Duration(health.GetTimeoutMillis()) * time.Millisecond, Weak: health.GetWeak(),
			}
		}
		intent.Backends = append(intent.Backends, backend)
	}
	return runtime.NewEdgeRoute(intent)
}

func boundedUint16(value uint32) (uint16, bool) {
	if value > math.MaxUint16 {
		return 0, false
	}
	return uint16(value), true
}

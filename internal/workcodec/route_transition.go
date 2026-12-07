package workcodec

import (
	"crypto/sha256"
	"math"
	"net/netip"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
)

type RouteTransitionEvidence = agentv1.RouteTransitionEvidence

// RouteTransitionDigest binds the entire configured route, including unready backends.
func RouteTransitionDigest(evidence *RouteTransitionEvidence) (work.Digest, error) {
	backends := evidence.GetBackends()
	if !validate.ApplicationHostname(evidence.GetHostname()) || !validTransitionID(evidence.GetRouteId()) ||
		!validTransitionID(evidence.GetGroupId()) || evidence.GetRouteGeneration() == 0 ||
		evidence.GetRouteGeneration() > math.MaxInt64 || len(backends) < 1 || len(backends) > 32 {
		return work.Digest{}, ErrWorkDenied
	}
	endpoints := make(map[transitionEndpoint]struct{}, len(backends))
	for _, backend := range backends {
		endpoint, ok := transitionBackend(backend)
		if !ok {
			return work.Digest{}, ErrWorkDenied
		}
		if _, exists := endpoints[endpoint]; exists {
			return work.Digest{}, ErrWorkDenied
		}
		endpoints[endpoint] = struct{}{}
	}
	body, err := Canonical(evidence)
	if err != nil {
		return work.Digest{}, err
	}
	return sha256.Sum256(append([]byte("codename.agent.v1/route-transition-evidence/1\x00"), body...)), nil
}

// transitionEndpoint is the private address and port a backend listens on.
// Two backends of one route must not share it.
type transitionEndpoint struct {
	address netip.Addr
	port    uint32
}

// transitionBackend validates one evidence backend and returns its endpoint.
func transitionBackend(backend *agentv1.RouteTransitionBackend) (transitionEndpoint, bool) {
	ip, err := netip.ParseAddr(backend.GetPrivateAddress())
	if err != nil || ip.String() != backend.GetPrivateAddress() || !validate.PrivateBackendIP(ip) ||
		backend.GetPort() == 0 || backend.GetPort() > math.MaxUint16 ||
		!validTransitionID(backend.GetBackendId()) || !validTransitionID(backend.GetRevisionId()) ||
		!validTransitionID(backend.GetPlacementId()) || !validTransitionID(backend.GetWorkloadTargetId()) {
		return transitionEndpoint{}, false
	}
	return transitionEndpoint{address: ip, port: backend.GetPort()}, true
}

func validTransitionID(value string) bool {
	id, err := work.ParseID(value)
	return err == nil && id != (work.ID{}) && id.String() == value
}

func RouteTransition(intent work.RouteIntent) *RouteTransitionEvidence {
	evidence := &RouteTransitionEvidence{
		RouteId: intent.Resource.ID.String(), GroupId: intent.Group.String(),
		RouteGeneration: uint64(intent.Resource.Generation), Hostname: string(intent.Hostname),
	}
	for _, endpoint := range intent.Backends {
		binding := endpoint.Binding
		evidence.Backends = append(evidence.Backends, &agentv1.RouteTransitionBackend{
			BackendId: binding.ID.String(), RevisionId: binding.Revision.String(),
			PlacementId: binding.Placement.String(), WorkloadTargetId: binding.Target.String(),
			PrivateAddress: endpoint.Host, Port: uint32(endpoint.Port),
		})
	}
	return evidence
}

package agentwire

import (
	"net/netip"
	"slices"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

func RuntimeObservation(ref runtime.ResourceRef, seen runtime.Observation, applied runtime.AppliedResource) *workcodec.Observation {
	result := &agentv1.ResourceObservation{
		ResourceId: ref.ID.String(), ResourceGeneration: uint64(ref.Generation),
		Ready: seen.Ready, DataReachable: seen.Ready,
	}
	if seen.RevisionID != (work.ID{}) {
		result.RevisionId = seen.RevisionID.String()
	}
	if applied.OperationID != (work.ID{}) && applied.Generation == ref.Generation {
		result.AppliedOperationId = applied.OperationID.String()
		result.AppliedStep = new(uint32(applied.Step))
		result.AppliedWorkDigest = applied.WorkDigest[:]
	}
	for _, condition := range seen.Conditions {
		if condition >= work.ResourceReady && condition <= work.ResourceIsolationDegraded {
			result.Conditions = append(result.Conditions, agentv1.ResourceCondition(condition))
		}
	}
	addDockerObservation(result, seen.Docker, applied)
	result.DockerServingRevisions = dockerServingRevisions(seen.Docker, applied)
	addRouteObservation(result, seen.Edge)
	addClusterRouteAddress(result, seen.RouteAddress)
	now := seen.ObservedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return &workcodec.Observation{ObservedAt: timestamppb.New(now), ObservedGeneration: uint64(ref.Generation),
		Resources: []*agentv1.ResourceObservation{result}}
}

func addDockerObservation(result *agentv1.ResourceObservation, replicas []runtime.DockerReplica, applied runtime.AppliedResource) {
	for _, replica := range replicas {
		if replica.RevisionID != applied.RevisionID || replica.RestartOrdinal != applied.RestartOrdinal ||
			applied.Generation == 0 || !replica.Running {
			continue
		}
		result.ImageDigest, result.SpecDigest = replica.ImageDigest[:], replica.SpecDigest[:]
		result.RestartOrdinal = new(replica.RestartOrdinal)
		if replica.Uplink.Port() != 0 && validate.PrivateBackendIP(replica.Uplink.Addr()) {
			result.PrivateUplink = replica.Uplink.String()
		}
		return
	}
}

func addRouteObservation(result *agentv1.ResourceObservation, route *runtime.RouteObservation) {
	if route == nil {
		return
	}
	result.RouteGeneration = new(uint64(route.Resource.Generation))
	if route.Transition != nil {
		evidence := workcodec.RouteTransition(*route.Transition)
		if _, err := workcodec.RouteTransitionDigest(evidence); err == nil {
			result.RouteTransitionEvidence = evidence
		}
	}
	if !route.ReadyAt.IsZero() {
		result.PublicReadyAt = timestamppb.New(route.ReadyAt)
	}
	result.ServingCertificate = servingCertificate(route.Certificate)
	for _, backend := range route.Backends {
		address, err := netip.ParseAddr(backend.Endpoint.Host)
		if err == nil && backend.Ready && backend.Endpoint.Port != 0 && validate.PrivateBackendIP(address) {
			result.ReadyEdgeBackends = append(result.ReadyEdgeBackends, netip.AddrPortFrom(address, backend.Endpoint.Port).String())
		}
	}
	slices.Sort(result.ReadyEdgeBackends)
	result.ReadyEdgeBackends = slices.Compact(result.ReadyEdgeBackends)
}

// servingCertificate carries a verified leaf whose SNI is a valid route host name.
func servingCertificate(certificate *runtime.ServingCertificate) *agentv1.RouteServingCertificate {
	if certificate == nil || certificate.NotAfter.IsZero() || certificate.LeafSHA256 == (work.Digest{}) ||
		!validate.ApplicationHostname(string(certificate.ServerName)) {
		return nil
	}
	return &agentv1.RouteServingCertificate{LeafSha256: certificate.LeafSHA256[:], NotAfter: timestamppb.New(certificate.NotAfter),
		ServerName: string(certificate.ServerName)}
}

func addClusterRouteAddress(result *agentv1.ResourceObservation, route *runtime.RouteAddressEvidence) {
	if route == nil {
		return
	}
	var profile agentv1.RouteProfile
	switch route.Profile {
	case runtime.ProfileGateway:
		profile = agentv1.RouteProfile_ROUTE_PROFILE_GATEWAY
	case runtime.ProfileIngress:
		profile = agentv1.RouteProfile_ROUTE_PROFILE_INGRESS
	default:
		return
	}
	evidence := &agentv1.RouteAddressEvidence{SourceProfile: profile, Namespace: route.Namespace, Name: route.Name,
		ResourceUid: route.ResourceUID, ObservedGeneration: uint64(route.ObservedGeneration)}
	for _, address := range route.PublicIPs {
		evidence.PublicIps = append(evidence.PublicIps, address.String())
	}
	result.RouteAddressEvidence = evidence
}

// CandidateObservation uses the existing resource report fields to bind a
// connector's readiness sample to its prepared workload.
func CandidateObservation(candidate runtime.CandidateWork, seen runtime.CandidateObservation) *workcodec.Observation {
	observation := runtime.Observation{RevisionID: seen.Revision, ObservedAt: seen.ObservedAt, Ready: seen.Ready}
	if seen.Ready {
		observation.Conditions = []work.ResourceCondition{work.ResourceReady}
	}
	report := RuntimeObservation(candidate.Resource, observation, candidate.Applied)
	report.Resources[0].ImageDigest = seen.Image[:]
	return report
}

package gateway

import (
	"context"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

const (
	resourceReportInterval = agentwire.ResourceObservationMinInterval
	resourceReportRefresh  = agentwire.ResourceObservationRefresh
	resourceReportTracked  = 256
)

type resourceReport struct {
	digest work.Digest
	at     time.Time
}

// resourceReports bounds one session to changed state and a periodic refresh per resource.
type resourceReports struct {
	seen map[work.ID]resourceReport
}

func (r *resourceReports) admit(resource work.ID, digest work.Digest, now time.Time) bool {
	last := r.seen[resource]
	wait := resourceReportRefresh
	if last.digest != digest {
		wait = resourceReportInterval
	}
	return r.admitAfter(resource, digest, now, wait)
}

func (r *resourceReports) admitAfter(resource work.ID, digest work.Digest, now time.Time, wait time.Duration) bool {
	last, known := r.seen[resource]
	if (known && now.Before(last.at.Add(wait))) || (!known && len(r.seen) >= resourceReportTracked) {
		return false
	}
	if r.seen == nil {
		r.seen = make(map[work.ID]resourceReport)
	}
	r.seen[resource] = resourceReport{digest: digest, at: now}
	return true
}

func edgeObservationPeer(l live) bool {
	return l.peer.Identity.GetTargetKind() == agentwire.ServerTarget &&
		slices.Equal(l.peer.Identity.GetRoles(), []agentwire.AgentRole{agentwire.EdgeRole})
}

// Unusable observations are dropped. An invalid identity or signature is rejected.
func (g *Gateway) recordResourceObservation(ctx context.Context, s stream, l live, report *agentwire.Observation, now time.Time) error {
	if !boundReport(l, report) {
		return agentwire.Denied()
	}
	seen, err := agentwire.ParseResourceObservation(report, now)
	routeReport := seen.Route != nil || seen.RouteTransition != nil
	// A cluster connector reports its Kubernetes route resources (R-KR6); they
	// carry no transition evidence.
	connectorRoute := seen.Route != nil && seen.RouteTransition == nil && agentwire.KubernetesInventoryPeer(l.peer.Identity)
	if err != nil || routeReport != edgeObservationPeer(l) && !connectorRoute || l.mode != agentwire.Normal || l.resources == nil {
		return nil
	}
	if !signedByPeer(s, report) {
		return agentwire.Denied()
	}
	digest, digestErr := agentwire.ResourceReportCadenceDigest(report, seen.Counter)
	frame, frameErr := agentwire.ResourceObservationFrame(report)
	if digestErr != nil || frameErr != nil {
		return nil
	}
	admit := l.resources.admit
	if seen.DockerServing {
		admit = func(resource work.ID, digest work.Digest, now time.Time) bool {
			return l.resources.admitAfter(resource, digest, now, 3*time.Second)
		}
	}
	if !admit(seen.Resource, digest, now) {
		return nil
	}
	return g.queueReport(ctx, l, "resource-observation", frame)
}

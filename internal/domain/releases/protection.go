package releases

import (
	"slices"

	"github.com/codename-dev/codename/internal/platform/work"
)

func (p PlacementState) protects(revision Revision) bool {
	if revision == p.LastHealthy || revision == p.PreviousHealthy {
		return true
	}
	for _, target := range p.Targets {
		if revision == target.Serving || slices.ContainsFunc(target.Retained, func(r RetainedInstance) bool { return r.Revision == revision }) {
			return true
		}
	}
	return false
}

func (p PlacementState) DefaultRollback() (Revision, bool) {
	if !p.LastHealthy.valid() {
		return Revision{}, false
	}
	for _, target := range p.Targets {
		if target.Serving != p.LastHealthy {
			return p.LastHealthy, true
		}
	}
	if p.PreviousHealthy.valid() {
		return p.PreviousHealthy, true
	}
	return p.LastHealthy, true
}

func (s State) Mixed() bool {
	var first work.ID
	for _, placement := range s.Placements {
		for _, target := range placement.Targets {
			if !target.Serving.valid() {
				continue
			}
			if first != (work.ID{}) && first != target.Serving.ID {
				return true
			}
			first = target.Serving.ID
		}
	}
	return false
}

func (s State) ProtectsDigest(digest work.Digest) bool {
	for _, placement := range s.Placements {
		if placement.LastHealthy.Digest == digest || placement.PreviousHealthy.Digest == digest {
			return true
		}
		for _, target := range placement.Targets {
			if target.Serving.Digest == digest || slices.ContainsFunc(target.Retained, func(r RetainedInstance) bool {
				return r.Digest == digest
			}) {
				return true
			}
		}
	}
	if s.Run == nil || (s.Run.Status != Pending && s.Run.Status != EffectUnknown) {
		return false
	}
	return slices.ContainsFunc(s.Run.Plan.Deployments, func(d Deployment) bool { return d.Revision.Digest == digest })
}

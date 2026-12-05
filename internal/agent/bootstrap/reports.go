package bootstrap

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/workcodec"
)

type resourceJournal interface {
	AppliedResources(context.Context) ([]work.ResourceRef, error)
	LastApplied(context.Context, work.ID) (runtime.AppliedResource, error)
}

type runtimeReportSource struct {
	journal  resourceJournal
	executor runtime.RuntimeExecutor
	target   runtime.TargetRef
}

// reportInterval is the cadence of both report loops.
const reportInterval = 5 * time.Second

// start runs the resource sweep and the candidate readiness polls on separate
// cadences. Every applied resource, K route resources included, costs the
// sweep an observation, so a candidate poll that waited for the sweep would
// stretch the readiness interval past the gap the control plane accepts.
func (s runtimeReportSource) start(ctx context.Context) <-chan *workcodec.Observation {
	reports := make(chan *workcodec.Observation)
	var loops sync.WaitGroup
	loops.Go(func() {
		every(ctx, func() { s.collect(ctx, reports) })
	})
	loops.Go(func() {
		var previous map[work.Digest]work.Digest
		every(ctx, func() { previous = s.collectCandidates(ctx, reports, previous) })
	})
	go func() {
		loops.Wait()
		close(reports)
	}()
	return reports
}

func every(ctx context.Context, poll func()) {
	ticker := time.NewTicker(reportInterval)
	defer ticker.Stop()
	for ctx.Err() == nil {
		poll()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s runtimeReportSource) collect(ctx context.Context, reports chan<- *workcodec.Observation) {
	refs, err := s.journal.AppliedResources(ctx)
	if err != nil {
		return
	}
	seenIDs := make(map[work.ID]bool, len(refs))
	for _, ref := range refs {
		applied, err := s.journal.LastApplied(ctx, ref.ID)
		if err != nil || applied.Generation != ref.Generation {
			continue
		}
		seenIDs[ref.ID] = true
		if !s.reportResource(ctx, reports, ref, applied) {
			return
		}
	}
	reader, ok := s.executor.(interface {
		OwnedResources(context.Context, runtime.TargetRef) ([]runtime.ResourceRef, error)
	})
	if !ok {
		return
	}
	probe, cancel := context.WithTimeout(ctx, 3*time.Second)
	owned, err := reader.OwnedResources(probe, s.target)
	cancel()
	if err != nil {
		return
	}
	for _, ref := range owned {
		if !seenIDs[ref.ID] && !s.reportResource(ctx, reports, ref, runtime.AppliedResource{}) {
			return
		}
	}
}

func (s runtimeReportSource) reportResource(ctx context.Context, reports chan<- *workcodec.Observation,
	ref work.ResourceRef, applied runtime.AppliedResource) bool {
	probe, cancel := context.WithTimeout(ctx, 3*time.Second)
	observe := s.executor.Observe
	if applied == (runtime.AppliedResource{}) {
		if owner, ok := s.executor.(interface {
			ObserveOwnedResource(context.Context, runtime.TargetRef, runtime.ResourceRef) (runtime.Observation, error)
		}); ok {
			observe = owner.ObserveOwnedResource
		}
	}
	seen, err := observe(probe, s.target, ref)
	cancel()
	if err != nil || seen.Resource.ID != ref.ID || seen.Resource.Generation != ref.Generation || seen.Target != s.target {
		seen = runtime.Observation{}
	}
	if applied == (runtime.AppliedResource{}) &&
		len(seen.Docker) == 0 && (seen.Edge == nil || seen.Edge.Transition == nil) && !slices.Contains(seen.Conditions, work.ResourceServing) {
		return true
	}
	report := agentwire.RuntimeObservation(ref, seen, applied)
	select {
	case <-ctx.Done():
		return false
	case reports <- report:
		return true
	}
}

func (s runtimeReportSource) collectCandidates(ctx context.Context, reports chan<- *workcodec.Observation,
	previous map[work.Digest]work.Digest) map[work.Digest]work.Digest {
	journal, canRead := s.journal.(interface {
		CandidateWork(context.Context) ([]runtime.CandidateWork, error)
	})
	executor, canObserve := s.executor.(interface {
		ObserveCandidate(context.Context, runtime.ResourceRef) (runtime.CandidateObservation, error)
	})
	if !canRead || !canObserve || s.target.Kind != work.RuntimeKubernetes {
		return nil
	}
	candidates, err := journal.CandidateWork(ctx)
	if err != nil {
		return nil
	}
	current := make(map[work.Digest]work.Digest, len(candidates))
	for _, candidate := range candidates {
		probe, cancel := context.WithTimeout(ctx, 3*time.Second)
		seen, err := executor.ObserveCandidate(probe, candidate.Resource)
		cancel()
		if err != nil || seen.Revision == (work.ID{}) {
			continue
		}
		digest := candidate.Applied.WorkDigest
		current[digest] = seen.Instance
		// A new Pod or Ready transition breaks the sampled interval even
		// if the workload has regained Ready by the next poll.
		if last, found := previous[digest]; found && seen.Instance != last {
			seen.Ready = false
		}
		select {
		case <-ctx.Done():
			return nil
		case reports <- agentwire.CandidateObservation(candidate, seen):
		}
	}
	return current
}

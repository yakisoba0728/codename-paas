package bootstrap

import (
	"context"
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

func (s runtimeReportSource) start(ctx context.Context) <-chan *workcodec.Observation {
	reports := make(chan *workcodec.Observation)
	go func() {
		defer close(reports)
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		var previous map[work.Digest]work.Digest
		for ctx.Err() == nil {
			s.collect(ctx, reports)
			previous = s.collectCandidates(ctx, reports, previous)
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return reports
}

func (s runtimeReportSource) collect(ctx context.Context, reports chan<- *workcodec.Observation) {
	refs, err := s.journal.AppliedResources(ctx)
	if err != nil {
		return
	}
	for _, ref := range refs {
		applied, err := s.journal.LastApplied(ctx, ref.ID)
		if err != nil || applied.Generation != ref.Generation {
			continue
		}
		probe, cancel := context.WithTimeout(ctx, 3*time.Second)
		seen, err := s.executor.Observe(probe, s.target, ref)
		cancel()
		if err != nil || seen.Resource.ID != ref.ID || seen.Resource.Generation != ref.Generation || seen.Target != s.target {
			seen = runtime.Observation{}
		}
		report := agentwire.RuntimeObservation(ref, seen, applied)
		select {
		case <-ctx.Done():
			return
		case reports <- report:
		}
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

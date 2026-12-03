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
		for ctx.Err() == nil {
			s.collect(ctx, reports)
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

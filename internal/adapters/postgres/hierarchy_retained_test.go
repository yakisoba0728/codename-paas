package postgres

import (
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/domain/releases"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

// Only failed candidates count as retained instances to show. The serving
// instance a stopped exclusive Prepare left is kept but not listed.
func TestRetainedCandidatesListOnlyFailedCandidates(t *testing.T) {
	at := time.Date(2026, 12, 8, 4, 0, 0, 0, time.UTC)
	candidate := releases.Instance(releases.Revision{ID: work.ID{2}, Digest: work.Digest{2}}, 5)
	candidate.Operation, candidate.Candidate = work.ID{9}, true
	stopped := releases.Instance(releases.Revision{ID: work.ID{1}, Digest: work.Digest{1}}, 1)
	state := releases.State{
		Placements: map[work.ID]releases.PlacementState{{10}: {Targets: map[work.ID]releases.TargetState{
			{20}: {Retained: []releases.RetainedInstance{stopped, candidate}},
		}}},
		Run: &releases.Run{Progress: []releases.TargetProgress{{ObservedAt: at.Add(-time.Minute)}, {ObservedAt: at}}},
	}
	got, observed := retainedCandidates(state)
	want := []ports.RetainedInstance{{Revision: work.ID{2}, Operation: work.ID{9}, Ordinal: 5, HasOrdinal: true}}
	if len(got) != 1 || got[0] != want[0] || !observed.Equal(at) {
		t.Fatalf("retained candidates = %+v at %v", got, observed)
	}
	if got, _ := retainedCandidates(releases.State{}); len(got) != 0 {
		t.Fatalf("no checkpoint lists %+v", got)
	}
}

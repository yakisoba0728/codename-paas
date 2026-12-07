package releases

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
)

// A checkpoint written before retained elements had an ordinal still reads.
// Its element keeps protecting its revision but names no instance to recover.
func TestRetainedReadsTheEarlierForm(t *testing.T) {
	stray := revision(3)
	raw, err := json.Marshal(stray)
	if err != nil {
		t.Fatal(err)
	}
	var target TargetState
	if err := json.Unmarshal([]byte(`{"Retained":[`+string(raw)+`]}`), &target); err != nil {
		t.Fatal(err)
	}
	if len(target.Retained) != 1 || target.Retained[0].Revision != stray || target.Retained[0].RestartOrdinal != nil ||
		target.Retained[0].Candidate || target.Retained[0].Operation != (work.ID{}) {
		t.Fatalf("이전 형식 원소 복원 불일치: %+v", target.Retained)
	}
	state := State{Placements: map[work.ID]PlacementState{{10}: {Targets: map[work.ID]TargetState{{20}: target}}}}
	if !state.ProtectsDigest(stray.Digest) || target.Retained[0].Is(work.RuntimeDocker, stray, 0) ||
		!target.Retained[0].Is(work.RuntimeKubernetes, stray, 0) {
		t.Fatalf("이전 형식 원소의 보호·식별 불일치: %+v", target.Retained)
	}
}

// Two instances of one revision are kept apart by their restart ordinal, so
// settling the discard of one leaves the other protected.
func TestDiscardRemovesOnlyItsOwnOrdinal(t *testing.T) {
	base, candidate := revision(1), revision(2)
	state := servedState(t, base, 20)
	placement := state.Placements[work.ID{10}]
	target := placement.Targets[work.ID{20}]
	target.Retained = []RetainedInstance{Instance(candidate, 7)}
	placement.Targets[work.ID{20}] = target
	state.Placements[work.ID{10}] = placement
	start(t, &state, dockerPlan(2, candidate, 20))
	step(t, &state, Prepare, Succeeded)
	step(t, &state, Verify, Failed)
	kept := state.Placements[work.ID{10}].Targets[work.ID{20}].Retained
	if len(kept) != 2 || !kept[1].Candidate || kept[1].Operation != (work.ID{2}) || *kept[1].RestartOrdinal != 0 {
		t.Fatalf("실패 후보 원소 불일치: %+v", kept)
	}
	step(t, &state, Drain, Succeeded)
	kept = state.Placements[work.ID{10}].Targets[work.ID{20}].Retained
	if len(kept) != 1 || !kept[0].Is(work.RuntimeDocker, candidate, 7) || !state.ProtectsDigest(candidate.Digest) {
		t.Fatalf("다른 순번의 원소까지 지움: %+v", kept)
	}
}

// The serving instance an exclusive Prepare stopped is retained but was routed
// before, so only the failed candidate is marked for recovery.
func TestStoppedServingInstanceIsNoCandidate(t *testing.T) {
	var state State
	a, b, c := revision(1), revision(2), revision(3)
	for i, desired := range []Revision{a, b} {
		start(t, &state, singleWriterPlan(byte(i+1), desired))
		complete(t, &state)
	}
	start(t, &state, singleWriterPlan(3, c))
	cmd, ok, err := state.Next(state.Run.Plan.OperationID)
	if err != nil || !ok {
		t.Fatal(err)
	}
	if err := state.Record(Result{Token: cmd.Token, Effect: Failed, ObservedAt: time.Now(), PreviousStopped: true}); err != nil {
		t.Fatal(err)
	}
	retained := state.Placements[work.ID{10}].Targets[cmd.Token.Target.TargetID].Retained
	var candidate, stopped *RetainedInstance
	for i := range retained {
		switch retained[i].Revision {
		case c:
			candidate = &retained[i]
		case b:
			stopped = &retained[i]
		}
	}
	if candidate == nil || !candidate.Candidate || candidate.Operation != (work.ID{3}) || candidate.RestartOrdinal == nil ||
		stopped == nil || stopped.Candidate || stopped.RestartOrdinal == nil {
		t.Fatalf("배타 서비스의 보존 원소 불일치: %+v", retained)
	}
}

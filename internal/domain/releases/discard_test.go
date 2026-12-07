package releases

import (
	"slices"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
)

func dockerPlan(number byte, revision Revision, targets ...byte) Plan {
	deployment := Deployment{PlacementID: work.ID{10}, Revision: revision}
	for _, id := range targets {
		deployment.Targets = append(deployment.Targets, target(work.RuntimeDocker, id))
	}
	return Plan{OperationID: work.ID{number}, Generation: work.Generation(number), Fence: work.ResourceFence(number),
		Deployments: []Deployment{deployment}}
}

func servedState(t *testing.T, base Revision, targets ...byte) State {
	t.Helper()
	var state State
	start(t, &state, dockerPlan(1, base, targets...))
	for range targets {
		complete(t, &state)
	}
	if state.Run.Status != Successful {
		t.Fatalf("기준 배포 실패: %+v", state.Run)
	}
	return state
}

// A candidate that fails its sustained readiness is retired by the same run in
// the target's Drain step. The run then ends without touching what served.
func TestFailedCandidateIsDiscardedBeforeTheRunEnds(t *testing.T) {
	base, candidate := revision(1), revision(2)
	state := servedState(t, base, 20)
	start(t, &state, dockerPlan(2, candidate, 20))
	step(t, &state, Prepare, Succeeded)
	verify := step(t, &state, Verify, Failed)
	if state.Run.Status != Pending || !state.Run.Discarding || !state.ProtectsDigest(candidate.Digest) {
		t.Fatalf("정리 전에 종결하거나 후보 보호를 잃음: %+v", state.Run)
	}
	discard := step(t, &state, Drain, Succeeded)
	if !discard.Discard || discard.Retiring != candidate || discard.Ordinal != 0 ||
		discard.Token.Sequence != verify.Token.Sequence+2 {
		t.Fatalf("정리 명령 불일치: %+v", discard)
	}
	run, placement := state.Run, state.Placements[work.ID{10}]
	target := placement.Targets[work.ID{20}]
	if run.Status != Unsuccessful || run.Progress[0].Phase != Verify || run.Progress[0].Effect != Failed {
		t.Fatalf("실패 단계 표시 또는 종결 불일치: %+v", run)
	}
	if placement.LastHealthy != base || target.Serving != base || keeps(target.Retained, candidate) {
		t.Fatalf("정리 뒤 배치 상태 불일치: %+v", placement)
	}
	if _, more, err := state.Next(run.Plan.OperationID); err != nil || more {
		t.Fatalf("종결 뒤 명령: %v %v", more, err)
	}
}

// Redeploying the serving instance only converges it, so its failure retires nothing.
func TestConvergedInstanceIsNeverDiscarded(t *testing.T) {
	base := revision(1)
	state := servedState(t, base, 20)
	start(t, &state, dockerPlan(2, base, 20))
	prepare := step(t, &state, Prepare, Succeeded)
	if prepare.Previous != base || prepare.Ordinal != prepare.PreviousOrdinal {
		t.Fatalf("수렴 후보 불일치: %+v", prepare)
	}
	step(t, &state, Verify, Failed)
	if state.Run.Status != Unsuccessful || state.Run.Discarding {
		t.Fatalf("서빙 인스턴스 정리 시도: %+v", state.Run)
	}
	if state.Placements[work.ID{10}].Targets[work.ID{20}].Serving != base {
		t.Fatal("서빙 인스턴스가 바뀜")
	}
}

// A rejected Prepare had no effect and a Kubernetes target keeps its own
// handling, so both keep the earlier ending.
func TestDiscardOnlyFollowsAnEffectiveDockerFailure(t *testing.T) {
	base, candidate := revision(1), revision(2)
	state := servedState(t, base, 20)
	start(t, &state, dockerPlan(2, candidate, 20))
	step(t, &state, Prepare, Failed)
	if state.Run.Status != Unsuccessful || state.Run.Discarding {
		t.Fatalf("거부된 준비 뒤 정리 시도: %+v", state.Run)
	}

	var cluster State
	kubernetes := Plan{OperationID: work.ID{3}, Generation: 3, Fence: 3, Deployments: []Deployment{
		{PlacementID: work.ID{11}, Revision: candidate, Targets: []Target{target(work.RuntimeKubernetes, 22)}}}}
	start(t, &cluster, kubernetes)
	step(t, &cluster, Prepare, Succeeded)
	step(t, &cluster, Verify, Failed)
	if cluster.Run.Status != Unsuccessful || cluster.Run.Discarding {
		t.Fatalf("K 후보에 Docker 정리 적용: %+v", cluster.Run)
	}
}

// A Prepare the node completed with a failure code can leave its instance, so
// the run retires it in the target's Drain step before it ends.
func TestCompletedPrepareFailureIsDiscarded(t *testing.T) {
	base, candidate := revision(1), revision(2)
	state := servedState(t, base, 20)
	start(t, &state, dockerPlan(2, candidate, 20))
	prepare, _, err := state.Next(state.Run.Plan.OperationID)
	if err != nil || prepare.Token.Phase != Prepare {
		t.Fatalf("준비 명령: %+v %v", prepare, err)
	}
	if err := state.Record(Result{Token: prepare.Token, Effect: Failed, ObservedAt: time.Now(), Completed: true}); err != nil {
		t.Fatal(err)
	}
	if state.Run.Status != Pending || !state.Run.Discarding || !state.ProtectsDigest(candidate.Digest) {
		t.Fatalf("실패 코드 완료 뒤 정리로 가지 않음: %+v", state.Run)
	}
	discard := step(t, &state, Drain, Succeeded)
	if !discard.Discard || discard.Retiring != candidate || discard.Token.Sequence != prepare.Token.Sequence+3 {
		t.Fatalf("정리 명령 불일치: %+v", discard)
	}
	placement := state.Placements[work.ID{10}]
	target := placement.Targets[work.ID{20}]
	if state.Run.Status != Unsuccessful || state.Run.Progress[0].Phase != Prepare || target.Serving != base ||
		placement.LastHealthy != base || keeps(target.Retained, candidate) {
		t.Fatalf("정리 뒤 상태 불일치: %+v %+v", state.Run, placement)
	}

	converged := servedState(t, base, 20)
	start(t, &converged, dockerPlan(2, base, 20))
	same, _, _ := converged.Next(converged.Run.Plan.OperationID)
	if err := converged.Record(Result{Token: same.Token, Effect: Failed, ObservedAt: time.Now(), Completed: true}); err != nil {
		t.Fatal(err)
	}
	if converged.Run.Status != Unsuccessful || converged.Run.Discarding {
		t.Fatalf("수렴한 서빙 인스턴스 정리 시도: %+v", converged.Run)
	}
}

// A discard that fails or stays unknown keeps the candidate protected.
func TestUnsettledDiscardKeepsTheCandidate(t *testing.T) {
	base, candidate := revision(1), revision(2)
	for _, effect := range []Effect{Failed, Unknown} {
		state := servedState(t, base, 20)
		start(t, &state, dockerPlan(2, candidate, 20))
		step(t, &state, Prepare, Succeeded)
		step(t, &state, Verify, Failed)
		step(t, &state, Drain, effect)
		want := Unsuccessful
		if effect == Unknown {
			want = EffectUnknown
		}
		target := state.Placements[work.ID{10}].Targets[work.ID{20}]
		if state.Run.Status != want || !keeps(target.Retained, candidate) || !state.ProtectsDigest(candidate.Digest) {
			t.Fatalf("정리 %v 뒤 상태 불일치: %+v %+v", effect, state.Run, target)
		}
	}
}

// In a replicated placement only the failed slot's candidate is discarded. The
// slots that already shifted stay, and the run is partially applied.
func TestDiscardIsLimitedToTheFailedSlot(t *testing.T) {
	base, candidate := revision(1), revision(2)
	state := servedState(t, base, 20, 21)
	start(t, &state, dockerPlan(2, candidate, 20, 21))
	complete(t, &state)
	step(t, &state, Prepare, Succeeded)
	verify := step(t, &state, Verify, Failed)
	discard := step(t, &state, Drain, Succeeded)
	if discard.Token.Target.TargetID != (work.ID{21}) || discard.Token.Sequence != verify.Token.Sequence+2 || discard.Retiring != candidate {
		t.Fatalf("다른 슬롯 정리: %+v", discard)
	}
	placement := state.Placements[work.ID{10}]
	if state.Run.Status != PartiallyApplied || placement.Targets[work.ID{20}].Serving != candidate ||
		placement.Targets[work.ID{21}].Serving != base || placement.LastHealthy != base {
		t.Fatalf("슬롯 단위 정리 불일치: %+v %+v", state.Run, placement)
	}
}

// A normal drain removes only what it retired and what now serves. A failed
// candidate that was never retired keeps its protection.
func TestDrainKeepsUnretiredInstances(t *testing.T) {
	base, stray, candidate := revision(1), revision(3), revision(2)
	state := servedState(t, base, 20)
	placement := state.Placements[work.ID{10}]
	target := placement.Targets[work.ID{20}]
	target.Retained = []RetainedInstance{{Revision: stray}}
	placement.Targets[work.ID{20}] = target
	state.Placements[work.ID{10}] = placement
	start(t, &state, dockerPlan(2, candidate, 20))
	complete(t, &state)
	got := state.Placements[work.ID{10}].Targets[work.ID{20}].Retained
	if len(got) != 1 || got[0].Revision != stray || got[0].RestartOrdinal != nil || !state.ProtectsDigest(stray.Digest) || state.ProtectsDigest(work.Digest{9}) {
		t.Fatalf("drain이 은퇴하지 않은 인스턴스를 지움: %+v", got)
	}
}

func keeps(retained []RetainedInstance, revision Revision) bool {
	return slices.ContainsFunc(retained, func(r RetainedInstance) bool { return r.Revision == revision })
}

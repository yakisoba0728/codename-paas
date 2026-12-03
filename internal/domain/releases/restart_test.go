package releases

import (
	"testing"

	"github.com/codename-dev/codename/internal/platform/work"
)

func TestRestartOrdinals(t *testing.T) {
	var state State
	rev := revision(1)
	initial := plan(1, rev)
	initial.Deployments = initial.Deployments[:1]
	start(t, &state, initial)
	for range 2 {
		if got := complete(t, &state); got.Ordinal != 0 {
			t.Fatalf("신규 리비전의 순번 = %d", got.Ordinal)
		}
	}

	restart := initial
	restart.Deployments = append([]Deployment(nil), initial.Deployments...)
	restart.Deployments[0].RestartOrdinal = 41
	restart.Restart = true
	restart.OperationID, restart.Generation, restart.Fence = work.ID{2}, 2, 2
	start(t, &state, restart)
	start(t, &state, restart)
	if got := step(t, &state, Prepare, Failed); got.Ordinal != 41 || got.PreviousOrdinal != 0 {
		t.Fatalf("첫 재시작 순번 불일치: %+v", got)
	}
	placement := initial.Deployments[0].PlacementID
	target := initial.Deployments[0].Targets[0].Ref.TargetID
	if got := state.Placements[placement]; got.Targets[target].AppliedOrdinal != 0 {
		t.Fatalf("실패 순번 처리 불일치: %+v", got)
	}

	restart.OperationID, restart.Generation, restart.Fence = work.ID{3}, 3, 3
	restart.Deployments[0].RestartOrdinal = 43
	start(t, &state, restart)
	for range 2 {
		if got := complete(t, &state); got.Ordinal != 43 || got.PreviousOrdinal != 0 {
			t.Fatalf("대상 간 발급 순번 불일치: %+v", got)
		}
	}

	initial.OperationID, initial.Generation, initial.Fence = work.ID{4}, 4, 4
	start(t, &state, initial)
	for range 2 {
		if got := complete(t, &state); got.Ordinal != 43 || got.PreviousOrdinal != 43 {
			t.Fatalf("같은 리비전 순번 유지 실패: %+v", got)
		}
	}

	initial.OperationID, initial.Generation, initial.Fence = work.ID{5}, 5, 5
	initial.Deployments[0].Revision = revision(2)
	start(t, &state, initial)
	for range 2 {
		if got := complete(t, &state); got.Ordinal != 0 || got.PreviousOrdinal != 43 {
			t.Fatalf("신규 리비전과 은퇴 순번 불일치: %+v", got)
		}
	}
}

func TestRestartKubernetesRestoresPriorOrdinal(t *testing.T) {
	var state State
	initial := plan(1, revision(1))
	initial.Deployments = initial.Deployments[1:]
	start(t, &state, initial)
	complete(t, &state)
	initial.Restart = true
	initial.Deployments[0].RestartOrdinal = 1
	initial.OperationID, initial.Generation, initial.Fence = work.ID{2}, 2, 2
	start(t, &state, initial)
	if got := step(t, &state, Prepare, Failed); got.Ordinal != 1 {
		t.Fatalf("K 재시작 순번 불일치: %+v", got)
	}
	if got := step(t, &state, Restore, Succeeded); got.Ordinal != 0 || got.PreviousOrdinal != 1 {
		t.Fatalf("K 복구 순번 불일치: %+v", got)
	}
	if state.Run.Status != Unsuccessful {
		t.Fatalf("복구 뒤 실패 상태 불일치: %v", state.Run.Status)
	}
}

func TestRestartRejectsAlreadyAppliedOrdinal(t *testing.T) {
	desired := revision(1)
	deployment := plan(1, desired).Deployments[0]
	deployment.RestartOrdinal = 41
	placement := PlacementState{LastHealthy: desired, Targets: make(map[work.ID]TargetState)}
	for _, target := range deployment.Targets {
		placement.Targets[target.Ref.TargetID] = TargetState{Target: target, Serving: desired, AppliedOrdinal: 41}
	}
	if placement.canRestart(deployment) {
		t.Fatal("같은 적용 순번으로 인스턴스를 다시 바꿀 수 있음")
	}
	deployment.RestartOrdinal++
	if !placement.canRestart(deployment) {
		t.Fatal("실제로 증가한 순번이 거부됨")
	}
}

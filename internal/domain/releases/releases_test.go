package releases

import (
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

func revision(id byte) Revision { return Revision{ID: work.ID{id}, Digest: work.Digest{id}} }

func target(kind work.RuntimeKind, id byte) Target {
	t := Target{Ref: work.TargetRef{Kind: kind, TargetID: work.ID{id}, AgentID: work.ID{id, 1}}, ResourceID: work.ID{id, 2}}
	if kind == work.RuntimeDocker {
		t.HostID = work.ID{id, 3}
	}
	return t
}

func plan(number byte, revision Revision) Plan {
	return Plan{
		OperationID: work.ID{number}, Generation: work.Generation(number), Fence: work.ResourceFence(number),
		Deployments: []Deployment{
			{PlacementID: work.ID{10}, Revision: revision, Targets: []Target{target(work.RuntimeDocker, 20), target(work.RuntimeDocker, 21)}},
			{PlacementID: work.ID{11}, Revision: revision, Targets: []Target{target(work.RuntimeKubernetes, 22)}},
		},
	}
}

func start(t *testing.T, state *State, plan Plan) {
	t.Helper()
	if err := state.Start(plan); err != nil {
		t.Fatal(err)
	}
}

func step(t *testing.T, state *State, expected Phase, effect Effect) Command {
	t.Helper()
	op := state.Run.Plan.OperationID
	cmd, ok, err := state.Next(op)
	if err != nil || !ok || cmd.Token.Phase != expected {
		t.Fatalf("단계 불일치: %+v, %v, %v", cmd, ok, err)
	}
	if replay, ok, err := state.Next(op); err != nil || !ok || replay != cmd {
		t.Fatalf("재전달 토큰 불일치: %+v, %v, %v", replay, ok, err)
	}
	if err := state.Record(Result{Token: cmd.Token, Effect: effect, ObservedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	return cmd
}

func complete(t *testing.T, state *State) Command {
	t.Helper()
	for _, phase := range []Phase{Prepare, Verify, Shift} {
		step(t, state, phase, Succeeded)
	}
	return step(t, state, Drain, Succeeded)
}

func TestMixedRolloutAndExplicitRollback(t *testing.T) {
	var state State
	base, candidate := revision(1), revision(2)
	start(t, &state, plan(1, base))
	for _, id := range []byte{20, 21, 22} {
		if got := complete(t, &state); got.Token.Target.TargetID != (work.ID{id}) {
			t.Fatalf("호스트 순서 불일치: %+v", got)
		}
	}
	if state.Run.Status != Successful || state.Mixed() {
		t.Fatalf("기준 릴리스 상태: %+v", state.Run)
	}
	start(t, &state, plan(2, candidate))
	if !state.ProtectsDigest(candidate.Digest) {
		t.Fatal("진행 중 digest 보호 누락")
	}
	complete(t, &state)
	step(t, &state, Prepare, Succeeded)
	step(t, &state, Verify, Failed)
	run := state.Run
	if run.Status != PartiallyApplied || !state.Mixed() || run.Progress[0].Phase != Drain ||
		run.Progress[1].Effect != Failed || run.Progress[2].Effect != 0 {
		t.Fatalf("부분 적용 집계 실패: %+v", run)
	}
	placement := state.Placements[work.ID{10}]
	if got, ok := placement.DefaultRollback(); !ok || got != base {
		t.Fatalf("롤백 대상 불일치: %+v", got)
	}
	if !state.ProtectsDigest(base.Digest) || !state.ProtectsDigest(candidate.Digest) {
		t.Fatal("기존 또는 후보 digest 보호 누락")
	}

	rollback := plan(3, base)
	rollback.Rollback = true
	rollback.Deployments = rollback.Deployments[:1]
	start(t, &state, rollback)
	complete(t, &state)
	complete(t, &state)
	if state.Mixed() || state.Run.Status != Successful || state.ProtectsDigest(candidate.Digest) {
		t.Fatalf("롤백 후 상태 불일치: %+v", state)
	}
}

func TestUnknownWaitsForFreshBoundEvidence(t *testing.T) {
	var state State
	request := plan(7, revision(1))
	start(t, &state, request)
	step(t, &state, Prepare, Unknown)
	run := state.Run
	cmd := *run.Current
	if _, available, err := state.Next(request.OperationID); err != nil || available || run.Status != EffectUnknown {
		t.Fatalf("결과 불명 작업 재전달: %v, %v, %v", available, run.Status, err)
	}
	if err := state.Start(plan(8, revision(2))); !errors.Is(err, errcode.RES002) {
		t.Fatalf("관측 중 후속 작업 접수: %v", err)
	}
	stale := Result{Token: cmd.Token, Effect: Succeeded, ObservedAt: run.UncertainAt}
	if err := state.Record(stale); !errors.Is(err, errcode.WORK001) {
		t.Fatalf("오래된 관측 결과: %v", err)
	}
	current := stale
	current.ObservedAt = current.ObservedAt.Add(time.Second)
	current.Token.Resource.Fence++
	if err := state.Record(current); !errors.Is(err, errcode.WORK001) {
		t.Fatalf("다른 펜스 관측 결과: %v", err)
	}
	current.Token = cmd.Token
	if err := state.Record(current); err != nil {
		t.Fatal(err)
	}
	if err := state.Record(current); err != nil {
		t.Fatalf("완료 관측 재전달 실패: %v", err)
	}
	step(t, &state, Verify, Failed)
	if run.Status != Unsuccessful || !state.ProtectsDigest(request.Deployments[0].Revision.Digest) {
		t.Fatalf("전환 전 실패 또는 후보 보호 불일치: %+v", run)
	}
}

func TestStartRejectsStaleOrUnsupportedPlans(t *testing.T) {
	var state State
	if err := state.Start(Plan{}); !errors.Is(err, errcode.RUN002) {
		t.Fatal(err)
	}
	a := plan(3, revision(1))
	start(t, &state, a)
	start(t, &state, plan(3, revision(1)))
	if err := state.Start(plan(3, revision(2))); !errors.Is(err, errcode.WORK001) {
		t.Fatal(err)
	}
	if err := state.Start(plan(2, revision(1))); !errors.Is(err, errcode.AGENT003) {
		t.Fatal(err)
	}
	if err := state.Record(Result{}); !errors.Is(err, errcode.AGENT003) {
		t.Fatal(err)
	}
	step(t, &state, Prepare, Failed)
	b := plan(4, revision(2))
	b.Deployments[1].Targets[0].Exclusive = true
	if err := state.Start(b); !errors.Is(err, errcode.RUN001) {
		t.Fatalf("Kubernetes에서 단일 writer 승인: %v", err)
	}
	b.Deployments[1].Targets[0].Exclusive = false
	b.Deployments[0].Targets[1].HostID = b.Deployments[0].Targets[0].HostID
	if err := state.Start(b); !errors.Is(err, errcode.RES002) {
		t.Fatalf("같은 호스트 중복 배치 승인: %v", err)
	}
	b = plan(4, revision(2))
	b.Rollback = true
	if err := state.Start(b); !errors.Is(err, errcode.RUN002) {
		t.Fatalf("보호 대상 밖 롤백 승인: %v", err)
	}
}

func TestPreviousHealthyAndExclusiveFailure(t *testing.T) {
	var state State
	a, b, c := revision(1), revision(2), revision(3)
	for i, desired := range []Revision{a, b} {
		p := singleWriterPlan(byte(i+1), desired)
		start(t, &state, p)
		complete(t, &state)
	}
	id := work.ID{10}
	placement := state.Placements[id]
	if got, ok := placement.DefaultRollback(); !ok || got != a || !state.ProtectsDigest(a.Digest) {
		t.Fatalf("직전 정상 리비전 보호 누락: %+v", placement)
	}

	start(t, &state, singleWriterPlan(3, c))
	cmd, ok, err := state.Next(state.Run.Plan.OperationID)
	if err != nil || !ok {
		t.Fatal(err)
	}
	if err := state.Record(Result{Token: cmd.Token, Effect: Failed, ObservedAt: time.Now(), PreviousStopped: true}); err != nil {
		t.Fatal(err)
	}
	placement = state.Placements[id]
	if got, ok := placement.DefaultRollback(); !ok || got != b || placement.Targets[cmd.Token.Target.TargetID].Serving.valid() {
		t.Fatalf("이전 writer 종료 후 실제 상태 불일치: %+v", placement)
	}
}

func singleWriterPlan(number byte, revision Revision) Plan {
	p := plan(number, revision)
	p.Deployments = p.Deployments[:1]
	p.Deployments[0].Targets = p.Deployments[0].Targets[:1]
	p.Deployments[0].Targets[0].Exclusive = true
	return p
}

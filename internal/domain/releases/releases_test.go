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
	step(t, state, Prepare, Succeeded)
	step(t, state, Verify, Succeeded)
	shift := step(t, state, Shift, Succeeded)
	if shift.Token.Target.Kind == work.RuntimeKubernetes {
		step(t, state, VerifyServing, Succeeded)
		step(t, state, Drain, Succeeded)
		return step(t, state, Retire, Succeeded)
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
	verify := step(t, &state, Verify, Failed)
	discard := step(t, &state, Drain, Succeeded)
	if !discard.Discard || discard.Retiring != candidate || discard.Token.Sequence != verify.Token.Sequence+2 {
		t.Fatalf("실패 후보 정리 명령 불일치: %+v", discard)
	}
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
	if run.Status != Pending || !run.Discarding || !state.ProtectsDigest(request.Deployments[0].Revision.Digest) {
		t.Fatalf("전환 전 실패 또는 후보 보호 불일치: %+v", run)
	}
	step(t, &state, Drain, Succeeded)
	if run.Status != Unsuccessful || state.ProtectsDigest(request.Deployments[0].Revision.Digest) {
		t.Fatalf("정리한 후보의 종결 또는 보호 해제 불일치: %+v", run)
	}
}

func TestStopSettledClosesUnsignedRun(t *testing.T) {
	var state State
	request := plan(7, revision(1))
	start(t, &state, request)
	if err := state.StopSettled(request.OperationID, false); err != nil {
		t.Fatal(err)
	}
	if run := state.Run; run.Status != Unsuccessful || run.Current != nil || !run.UncertainAt.IsZero() {
		t.Fatalf("stopped unsigned rollout has unexpected progress: %+v", run)
	}
	start(t, &state, plan(8, revision(2)))
}

func TestStopSettledPreservesConfirmedEffects(t *testing.T) {
	var state State
	request := plan(7, revision(1))
	start(t, &state, request)
	step(t, &state, Prepare, Succeeded)
	step(t, &state, Verify, Unknown)

	run := state.Run
	if err := state.StopSettled(work.ID{8}, true); !errors.Is(err, errcode.WORK002) {
		t.Fatalf("stopping another operation returned %v", err)
	}
	if err := state.StopSettled(request.OperationID, true); err != nil {
		t.Fatal(err)
	}
	if run.Status != PartiallyApplied || run.Current != nil || !run.UncertainAt.IsZero() {
		t.Fatalf("stopped rollout has unexpected progress: %+v", run)
	}
	if len(run.Results) != 1 || run.Results[0].Token.Phase != Prepare || run.Results[0].Effect != Succeeded {
		t.Fatalf("settlement discarded the confirmed Prepare result: %+v", run.Results)
	}
	if !state.ProtectsDigest(request.Deployments[0].Revision.Digest) {
		t.Fatal("settlement discarded the prepared revision")
	}
	if err := state.StopSettled(request.OperationID, true); !errors.Is(err, errcode.WORK002) {
		t.Fatalf("stopping an already settled rollout returned %v", err)
	}
	start(t, &state, plan(8, revision(2)))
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

func TestKubernetesRestoresSelectorBeforeRetiringFailedCandidate(t *testing.T) {
	var state State
	initial, candidate := revision(1), revision(2)
	create := plan(1, initial)
	create.Deployments = create.Deployments[1:]
	start(t, &state, create)
	complete(t, &state)
	upgrade := plan(2, candidate)
	upgrade.Deployments = upgrade.Deployments[1:]
	start(t, &state, upgrade)
	step(t, &state, Prepare, Succeeded)
	step(t, &state, Verify, Succeeded)
	step(t, &state, Shift, Succeeded)
	step(t, &state, VerifyServing, Failed)

	restore, ok, err := state.Next(upgrade.OperationID)
	if err != nil || !ok || restore.Token.Phase != RestoreSelector || restore.Previous != initial {
		t.Fatalf("selector 복구 단계 불일치: %+v, %v, %v", restore, ok, err)
	}
	now := time.Now()
	if err := state.Record(Result{Token: restore.Token, Effect: Failed, ObservedAt: now}); err != nil {
		t.Fatal(err)
	}
	if _, next, _ := state.Next(upgrade.OperationID); next || state.Run.Status != EffectUnknown {
		t.Fatal("복원 불명 상태에서 은퇴가 허용됨")
	}
	if err := state.Record(Result{Token: restore.Token, Effect: Succeeded, ObservedAt: now.Add(time.Second)}); err != nil {
		t.Fatal(err)
	}
	drain := step(t, &state, Drain, Succeeded)
	retire := step(t, &state, Retire, Succeeded)
	if drain.Retiring != candidate || retire.Retiring != candidate || state.Run.Status != Unsuccessful ||
		state.Placements[retire.PlacementID].Targets[retire.Token.Target.TargetID].Serving != initial {
		t.Fatalf("실패한 후보 은퇴 후 상태: %+v", state.Run)
	}
}

// A failed check of the selector restores it only to another revision that
// served before. Without one the candidate keeps the selector and is not retired.
func TestKubernetesKeepsSelectorWithoutAnEarlierRevision(t *testing.T) {
	initial := revision(1)
	for name, earlier := range map[string]bool{"first release": false, "same revision again": true} {
		t.Run(name, func(t *testing.T) {
			var state State
			release := plan(1, initial)
			release.Deployments = release.Deployments[1:]
			if earlier {
				start(t, &state, release)
				complete(t, &state)
				release = plan(2, initial)
				release.Deployments = release.Deployments[1:]
			}
			start(t, &state, release)
			step(t, &state, Prepare, Succeeded)
			step(t, &state, Verify, Succeeded)
			step(t, &state, Shift, Succeeded)
			check := step(t, &state, VerifyServing, Failed)
			next, ok, err := state.Next(release.OperationID)
			target := state.Placements[check.PlacementID].Targets[check.Token.Target.TargetID]
			if err != nil || ok || state.Run.Restoring || state.Run.Status != PartiallyApplied || target.Serving != initial {
				t.Fatalf("after the failed check: next %+v (%t, %v), run %+v, serving %+v", next, ok, err, state.Run, target.Serving)
			}
		})
	}
}

func TestDockerReapplyRequiresNewReceiptFenceWithoutChangingRevision(t *testing.T) {
	var state State
	image := revision(1)
	start(t, &state, singleWriterPlan(1, image))
	prior := complete(t, &state)
	start(t, &state, singleWriterPlan(2, image))
	command, ok, err := state.Next(state.Run.Plan.OperationID)
	if err != nil || !ok || command.Previous != command.Desired || command.Token.Resource.Fence <= prior.Token.Resource.Fence {
		t.Fatalf("같은 리비전 재적용 토큰: %+v, %v", command, err)
	}
	stale := command.Token
	stale.Resource = prior.Token.Resource
	if err := state.Record(Result{Token: stale, Effect: Succeeded, ObservedAt: time.Now()}); !errors.Is(err, errcode.WORK001) {
		t.Fatalf("이전 fence의 영수증 허용: %v", err)
	}
	last := complete(t, &state)
	if last.Retiring != (Revision{}) || state.Run.Status != Successful {
		t.Fatalf("같은 리비전 재적용 결과: %+v", state.Run)
	}
}

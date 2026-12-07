package bootstrap

import (
	"context"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

// simulatedDeliveries replays serial runtime deliveries on a fake clock. Each
// delivery needs its terminal receipt before the next one may take the fence.
type simulatedDeliveries struct {
	now       time.Time
	latency   time.Duration
	remaining int
	inFlight  bool
	completes time.Time
}

func (s *simulatedDeliveries) stage(context.Context) (bool, error) {
	if s.inFlight && s.now.Before(s.completes) {
		return false, stagePending(time.Second)
	}
	if s.inFlight {
		s.inFlight = false
		s.remaining--
	}
	if s.remaining == 0 {
		return true, nil
	}
	s.inFlight, s.completes = true, s.now.Add(s.latency)
	return false, stagePending(time.Second)
}

func (s *simulatedDeliveries) wait(_ context.Context, delay time.Duration) error {
	s.now = s.now.Add(delay)
	return nil
}

// stageAll counts the time to stage the largest approved input set when every
// return to the queue costs the snooze plus one queue poll.
func stageAll(t *testing.T, burst time.Duration, latency time.Duration) time.Duration {
	t.Helper()
	const queuePoll = time.Second
	sim := &simulatedDeliveries{now: time.Unix(0, 0), latency: latency, remaining: work.MaxRuntimeSecrets}
	start := sim.now
	for runs := 0; ; runs++ {
		if runs > 10*work.MaxRuntimeSecrets {
			t.Fatal("전달이 끝나지 않았습니다")
		}
		ready, err := driveRuntimeDeliveries(context.Background(), sim.now.Add(burst), runtimeDeliveryPoll,
			func() time.Time { return sim.now }, sim.wait, sim.stage)
		if ready {
			return sim.now.Sub(start)
		}
		var pending stagePending
		if !errors.As(err, &pending) {
			t.Fatalf("예상하지 않은 결과: %v", err)
		}
		sim.now = sim.now.Add(pending.RetryAfter() + queuePoll)
	}
}

func TestMaximumRuntimeSecretsStageWithinFreshnessWindow(t *testing.T) {
	window := work.RuntimeSecretStagingTTL - 30*time.Second
	// A pessimistic serial round trip per delivery: signing, gateway transfer,
	// node acceptance and completion, and the worker's receipt scan.
	const latency = 2500 * time.Millisecond
	if perQueueCycle := stageAll(t, 0, latency); perQueueCycle <= window {
		t.Fatalf("대조군: 전달마다 큐로 돌아가면 %s 걸려야 창(%s)을 넘습니다", perQueueCycle, window)
	}
	if took := stageAll(t, runtimeDeliveryBurst, latency); took > window {
		t.Fatalf("최대 런타임 시크릿 %d개의 전달이 %s 걸려 신선도 창 %s를 넘었습니다", work.MaxRuntimeSecrets, took, window)
	}
}

func TestRuntimeDeliveryBurstStopsOnSettlement(t *testing.T) {
	calls := 0
	ready, err := driveRuntimeDeliveries(context.Background(), time.Now().Add(time.Hour), time.Millisecond, time.Now,
		func(context.Context, time.Duration) error { return nil },
		func(context.Context) (bool, error) {
			calls++
			return false, nil
		})
	if ready || err != nil || calls != 1 {
		t.Fatalf("정산된 단계 뒤에도 전달을 계속했습니다: ready=%v err=%v calls=%d", ready, err, calls)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = driveRuntimeDeliveries(ctx, time.Now().Add(time.Hour), time.Millisecond, time.Now, waitRuntimeDelivery,
		func(context.Context) (bool, error) { return false, stagePending(time.Second) })
	var pending stagePending
	if !errors.As(err, &pending) {
		t.Fatalf("취소된 실행은 큐로 돌아가야 합니다: %v", err)
	}
}

func TestRuntimeDeliveryDecisions(t *testing.T) {
	ensure := work.StepNumber(4)
	first, ok := work.DockerSecretStep(ensure, 0)
	if !ok {
		t.Fatal("전달 단계를 배정할 수 없습니다")
	}
	stage := func(phase string, attempt uint32, expired bool) postgres.DockerSecretStage {
		s := postgres.DockerSecretStage{Step: first, Attempt: attempt}
		s.Phase, s.Expired = phase, expired
		return s
	}
	for _, tc := range []struct {
		name     string
		stage    postgres.DockerSecretStage
		decision runtimeDeliveryDecision
		step     work.StepNumber
	}{
		{"처음 전달", postgres.DockerSecretStage{}, runtimeSend, first},
		{"같은 세션 대기", stage("pending", 1, false), runtimeWait, 0},
		{"같은 세션 만료", stage("pending", 1, true), runtimeUnknown, 0},
		{"결과 불명", stage("ResultUnknown", 1, false), runtimeUnknown, 0},
		{"첫 거부는 같은 단계 키로 재발급", stage("Rejected", 1, false), runtimeSend, first},
		{"두 번째 거부는 실패", stage("Rejected", 2, false), runtimeFailed, 0},
		{"확인할 수 없는 완료는 실패", stage("Completed", 1, false), runtimeFailed, 0},
	} {
		decision, index, step := nextRuntimeDelivery(ensure, work.Digest{1}, []postgres.DockerSecretStage{tc.stage})
		if decision != tc.decision || index != 0 || step != tc.step {
			t.Errorf("%s: 결정 %d 단계 %d, 기대 %d 단계 %d", tc.name, decision, step, tc.decision, tc.step)
		}
	}
}

func sessionReceipt(t *testing.T, private ed25519.PrivateKey, unknown bool, session work.ID) postgres.RestartReceipt {
	t.Helper()
	phase := agentwire.Accepted
	if unknown {
		phase = agentwire.ResultUnknown
	}
	receipt := &agentwire.Receipt{OperationId: work.ID{9}.String(), Step: 1, Sequence: 1, Attempt: 1, LeaseFence: 1,
		ReceiptPhase: phase, WorkDigest: make([]byte, 32), AgentId: work.ID{5}.String(), TargetId: work.ID{4}.String(),
		TrustGeneration: 1, EnrollmentGeneration: 1,
		ReportProof: &agentwire.ReportProof{AgentId: work.ID{5}.String(), SessionId: session.String(), KeyId: "node-key",
			JournalCounter: 1, ReportSequence: 1}}
	signing, err := agentwire.SigningInput(receipt)
	if err != nil {
		t.Fatal(err)
	}
	return postgres.RestartReceipt{SigningBytes: signing, Signature: ed25519.Sign(private, signing)}
}

// N3: a session-bound delivery confirmed to have no effect continues with the
// next delivery round instead of a result of unknown effect.
func TestSupersededRuntimeDeliveryContinuesWithNextRound(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	ensure := work.StepNumber(4)
	first, _ := work.DockerSecretStep(ensure, 0)
	next, _ := work.NextDockerSecretStep(first)
	ended, current := work.ID{1}, work.ID{2}
	pending := func(unaccepted, expired bool, accepted postgres.RestartReceipt) postgres.DockerSecretStage {
		s := postgres.DockerSecretStage{Step: first, Attempt: 1, Accepted: accepted, Unaccepted: unaccepted}
		s.Phase, s.Expired, s.Session = "pending", expired, current
		return s
	}
	unknown := func(proof postgres.RestartReceipt) postgres.DockerSecretStage {
		s := postgres.DockerSecretStage{Step: first, Attempt: 1}
		s.Phase, s.Session = "ResultUnknown", current
		s.Proof.SigningBytes, s.Proof.Signature = proof.SigningBytes, proof.Signature
		return s
	}
	oldAccepted := sessionReceipt(t, private, false, ended)
	replayed := sessionReceipt(t, private, false, current)
	for _, tc := range []struct {
		name       string
		stage      postgres.DockerSecretStage
		decision   runtimeDeliveryDecision
		step       work.StepNumber
		superseded bool
	}{
		{"영수증 없는 미수락 입증", pending(true, true, postgres.RestartReceipt{}), runtimeSend, next, true},
		{"끝난 세션의 수락", pending(false, true, oldAccepted), runtimeSend, next, true},
		{"끝난 세션의 결과 불명", unknown(sessionReceipt(t, private, true, ended)), runtimeSend, next, true},
		{"현재 세션으로 재생된 수락은 확정 아님", pending(false, true, replayed), runtimeUnknown, 0, false},
		{"현재 세션의 결과 불명은 확정 아님", unknown(sessionReceipt(t, private, true, current)), runtimeUnknown, 0, false},
		{"저널 일치 전 만료는 확정 아님", pending(false, true, postgres.RestartReceipt{}), runtimeUnknown, 0, false},
		{"단절 중에는 대기", pending(false, false, postgres.RestartReceipt{}), runtimeWait, 0, false},
	} {
		decision, _, step := nextRuntimeDelivery(ensure, work.Digest{1}, []postgres.DockerSecretStage{tc.stage})
		if decision != tc.decision || step != tc.step {
			t.Errorf("%s: 결정 %d 단계 %d, 기대 %d 단계 %d", tc.name, decision, step, tc.decision, tc.step)
		}
		var key [32]byte
		copy(key[:], public)
		if got := signerConfirmsSuperseded(tc.stage, key); got != tc.superseded {
			t.Errorf("%s: 서명자 확인 %v, 기대 %v", tc.name, got, tc.superseded)
		}
	}
	forged := oldAccepted
	forged.Signature = make([]byte, ed25519.SignatureSize)
	var key [32]byte
	copy(key[:], public)
	if signerConfirmsSuperseded(pending(false, true, forged), key) {
		t.Error("서명자가 검증되지 않은 영수증의 세션으로 전달을 확정했습니다")
	}
}

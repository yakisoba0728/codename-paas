package bootstrap

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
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

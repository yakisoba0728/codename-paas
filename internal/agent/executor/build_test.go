package executor

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

type timedBuildRuntime struct{ runtime.RuntimeExecutor }

func (timedBuildRuntime) Apply(ctx context.Context, _ runtime.VerifiedEnvelope) (runtime.Receipt, error) {
	timer := time.NewTimer(20 * time.Second)
	defer timer.Stop()
	code := ""
	select {
	case <-timer.C:
	case <-ctx.Done():
		code = string(errcode.RUN002)
	}
	return runtime.Receipt{Outcome: runtime.OutcomeObserved, Code: code,
		Resource: work.ResourceRef{ID: work.ID{1}, Generation: 1}}, nil
}

func TestBuildRuntimeRenewsAndCancelsItsSessionLease(t *testing.T) {
	for _, blocked := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			e := Executor{Runtime: timedBuildRuntime{}}
			receipt := new(workcodec.Receipt)
			renewals := 0
			e.applyBuild(t.Context(), time.Now().Add(15*time.Second), func(context.Context) (time.Time, error) {
				renewals++
				if blocked {
					return time.Time{}, errDenied
				}
				return time.Now().Add(15 * time.Second), nil
			}, runtime.VerifiedEnvelope{}, receipt)
			if renewals == 0 || receipt.ReceiptPhase != workcodec.Completed || (receipt.Code == string(errcode.RUN002)) != blocked {
				t.Fatalf("리스 갱신 또는 완료 영수증 불일치 (%t): %v", blocked, receipt)
			}
		})
	}
}

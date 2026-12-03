package executor

import (
	"context"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

type BuilderBinder struct {
	Installation work.ID
	Target       work.TargetRef
	Verify       func(context.Context, string, []byte, []byte) error
}

func (b BuilderBinder) Bind(ctx context.Context, envelope *workcodec.SignedEnvelope) (runtime.VerifiedEnvelope, error) {
	if _, err := verifyRuntimeWork(ctx, envelope, b.Target, b.Installation, workcodec.ServerTarget, workcodec.BuilderRole, b.Verify); err != nil {
		return runtime.VerifiedEnvelope{}, err
	}
	if workcodec.IsRunBuild(envelope) {
		return workcodec.BindRunBuild(envelope)
	}
	return workcodec.BindBuildDelivery(envelope)
}

func (e Executor) applyBuild(ctx context.Context, lease time.Time, current func(context.Context) (time.Time, error),
	envelope runtime.VerifiedEnvelope, result *workcodec.Receipt) {
	if !time.Now().Before(lease) {
		result.ReceiptPhase, result.Code = workcodec.Rejected, string(errcode.RUN002)
		return
	}
	stage, finish := context.WithTimeout(ctx, work.RunBuildTimeout)
	defer finish()
	bounded, cancel := context.WithCancel(stage)
	defer cancel()
	done := make(chan runtime.Receipt, 1)
	go func() {
		report, err := e.Runtime.Apply(bounded, envelope)
		if err != nil || report.Outcome != runtime.OutcomeObserved && report.Outcome != runtime.OutcomeRejected {
			report = runtime.Receipt{Resource: envelope.Action().Resource(), Outcome: runtime.OutcomeObserved, Code: string(errcode.PLATFORM001)}
		}
		done <- report
	}()
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	expires := time.NewTimer(time.Until(lease))
	defer expires.Stop()
	for {
		select {
		case report := <-done:
			recordBuildResult(result, report)
			return
		case <-stage.Done():
			recordBuildResult(result, <-done)
			return
		case <-expires.C:
			cancel()
			recordBuildResult(result, <-done)
			return
		case <-tick.C:
			next, err := renewBuildLease(stage, lease, current)
			if err != nil || !time.Now().Before(next) {
				cancel()
				recordBuildResult(result, <-done)
				return
			}
			lease = next
			expires.Reset(time.Until(lease))
		}
	}
}

func renewBuildLease(ctx context.Context, lease time.Time, current func(context.Context) (time.Time, error)) (time.Time, error) {
	bounded, cancel := context.WithDeadline(ctx, lease)
	defer cancel()
	return current(bounded)
}

func recordBuildResult(result *workcodec.Receipt, report runtime.Receipt) {
	recordResult(result, report, nil)
	workcodec.RecordVerifiedBuild(result, report.VerifiedBuild)
}

// Package executor binds signed work to the node's durable execution boundary.
package executor

import (
	"context"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

type Journal interface {
	Accept(context.Context, *workcodec.SignedEnvelope, string) (*workcodec.Receipt, bool, error)
	Finish(context.Context, *workcodec.SignedEnvelope, *workcodec.Receipt, string) error
}

// Bind verifies the signature and local action policy and projects typed runtime work.
type Bind func(context.Context, *workcodec.SignedEnvelope) (runtime.VerifiedEnvelope, error)

type Executor struct {
	Journal Journal
	Bind    Bind
	Runtime runtime.RuntimeExecutor
}

type boundary struct {
	Identity   *workcodec.Hello
	Checkpoint *workcodec.HelloResult
	KeyID      string
	Current    func(context.Context) (time.Time, error)
	Publish    func(*workcodec.Receipt) error
}

func (e Executor) Run(ctx context.Context, envelope *workcodec.SignedEnvelope, identity *workcodec.Hello,
	checkpoint *workcodec.HelloResult, keyID string, current func(context.Context) (time.Time, error), publish func(*workcodec.Receipt) error,
) error {
	b := boundary{identity, checkpoint, keyID, current, publish}
	if !matches(envelope, b) || workcodec.CheckEnvelopeDigests(envelope) != nil {
		return workcodec.ErrWorkDenied
	}
	verified, err := e.Bind(ctx, workcodec.Clone(envelope))
	if err != nil {
		return workcodec.ErrWorkDenied
	}
	receipt, fresh, err := e.Journal.Accept(ctx, envelope, b.KeyID)
	if err != nil {
		return err
	}
	if !fresh {
		return b.Publish(receipt)
	}
	return e.execute(ctx, verified, envelope, receipt, b)
}

func matches(w *workcodec.SignedEnvelope, b boundary) bool {
	h, cp := b.Identity, b.Checkpoint
	return w.InstallationId == h.InstallationId && w.OrgId == h.OrgId && w.AgentId == h.AgentId &&
		w.TargetId == h.TargetId && w.TargetKind == h.TargetKind && slices.Contains(h.Roles, w.Role) &&
		w.ProtocolVersion == cp.ProtocolVersion && w.EnrollmentGeneration == h.EnrollmentGeneration &&
		w.TrustGeneration == h.TrustGeneration && w.PolicyGeneration == cp.PolicyGeneration &&
		w.ResourceGeneration != 0 && w.ResourceFence != 0 && w.LeaseFence != 0 &&
		w.Attempt != 0 && w.Sequence != 0 && len(w.Nonce) == 32
}

func (e Executor) execute(ctx context.Context, v runtime.VerifiedEnvelope, w *workcodec.SignedEnvelope, receipt *workcodec.Receipt, b boundary) error {
	check := b.Publish(receipt)
	var deadline time.Time
	if check == nil {
		deadline, check = b.Current(ctx)
	}
	result := workcodec.Clone(receipt)
	if check == nil {
		check = e.applyWithinLease(ctx, deadline, v, result)
	}
	if check != nil {
		result.ReceiptPhase, result.Code = workcodec.Rejected, "execution-not-authorized"
	}
	// Preserve the outcome even if the stream died during the effect.
	durable, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := e.Journal.Finish(durable, w, result, b.KeyID); err != nil {
		return err
	}
	if check != nil {
		return check
	}
	return b.Publish(result)
}

func (e Executor) applyWithinLease(ctx context.Context, deadline time.Time, v runtime.VerifiedEnvelope, result *workcodec.Receipt) error {
	bounded, cancel := context.WithDeadline(ctx, minTime(deadline, time.Now().Add(30*time.Second)))
	defer cancel()
	if err := bounded.Err(); err != nil {
		return err
	}
	report, err := e.Runtime.Apply(bounded, v)
	recordResult(result, report, err)
	return nil
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func recordResult(result *workcodec.Receipt, report runtime.Receipt, err error) {
	if report.Outcome == runtime.OutcomeRejected && report.Code != "" {
		result.ReceiptPhase, result.Code = workcodec.Rejected, report.Code
		return
	}
	if err != nil || report.Outcome != runtime.OutcomeObserved {
		result.ReceiptPhase, result.Code = workcodec.ResultUnknown, "result-unknown"
		return
	}
	result.ReceiptPhase, result.Code = workcodec.Completed, report.Code
	result.ObservedGeneration = uint64(report.Resource.Generation)
	if report.Resource.ID != (runtime.ID{}) {
		result.ResourceIds = []string{report.Resource.ID.String()}
	}
}

package executor

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

func TestExecutionRejectsMismatchedAuthorityBeforeBinding(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*workcodec.SignedEnvelope)
	}{
		{"installation", func(w *workcodec.SignedEnvelope) { w.InstallationId = w.InstallationId[:35] + "2" }},
		{"organization", func(w *workcodec.SignedEnvelope) { w.OrgId = w.OrgId[:35] + "2" }},
		{"agent", func(w *workcodec.SignedEnvelope) { w.AgentId = w.AgentId[:35] + "2" }},
		{"target", func(w *workcodec.SignedEnvelope) { w.TargetId = w.TargetId[:35] + "2" }},
		{"target kind", func(w *workcodec.SignedEnvelope) { w.TargetKind++ }},
		{"role", func(w *workcodec.SignedEnvelope) { w.Role++ }},
		{"protocol", func(w *workcodec.SignedEnvelope) { w.ProtocolVersion++ }},
		{"enrollment", func(w *workcodec.SignedEnvelope) { w.EnrollmentGeneration++ }},
		{"trust", func(w *workcodec.SignedEnvelope) { w.TrustGeneration++ }},
		{"policy", func(w *workcodec.SignedEnvelope) { w.PolicyGeneration++ }},
		{"resource generation", func(w *workcodec.SignedEnvelope) { w.ResourceGeneration = 0 }},
		{"resource fence", func(w *workcodec.SignedEnvelope) { w.ResourceFence = 0 }},
		{"lease fence", func(w *workcodec.SignedEnvelope) { w.LeaseFence = 0 }},
		{"attempt", func(w *workcodec.SignedEnvelope) { w.Attempt = 0 }},
		{"sequence", func(w *workcodec.SignedEnvelope) { w.Sequence = 0 }},
		{"nonce too short", func(w *workcodec.SignedEnvelope) { w.Nonce = w.Nonce[:31] }},
		{"nonce too long", func(w *workcodec.SignedEnvelope) { w.Nonce = append(w.Nonce, 0) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, cp, w := fixtureEnvelope(t)
			tc.change(w)
			digest, err := workcodec.WorkDigest(w)
			if err != nil {
				t.Fatal(err)
			}
			w.WorkDigest = digest[:]

			e := Executor{Bind: func(context.Context, *workcodec.SignedEnvelope) (runtime.VerifiedEnvelope, error) {
				t.Error("work reached the signature binder")
				return runtime.VerifiedEnvelope{}, errDenied
			}}
			err = e.Run(t.Context(), w, h, cp, "key", nil, nil)
			if !errors.Is(err, workcodec.ErrWorkDenied) {
				t.Fatalf("execution error = %v, want %v", err, workcodec.ErrWorkDenied)
			}
		})
	}
}

func TestExecutionCancellationRecordsRejectionBeforeRuntime(t *testing.T) {
	h, cp, w := fixtureEnvelope(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	runner := &testRuntime{outcome: runtime.OutcomeObserved}
	journal := &testJournal{fresh: true, receipt: &workcodec.Receipt{ReceiptPhase: workcodec.Accepted}}
	e := Executor{Journal: journal, Runtime: runner, Bind: func(context.Context, *workcodec.SignedEnvelope) (runtime.VerifiedEnvelope, error) {
		return runtime.VerifiedEnvelope{}, nil
	}}
	var publications int
	err := e.Run(ctx, w, h, cp, "key", func(context.Context) (time.Time, error) {
		cancel()
		return time.Now().Add(time.Minute), nil
	}, func(*workcodec.Receipt) error {
		publications++
		return nil
	})
	if !errors.Is(err, context.Canceled) || runner.calls != 0 || publications != 1 {
		t.Fatalf("execution after cancellation: error=%v calls=%d publications=%d", err, runner.calls, publications)
	}
	if got := journal.finished; got.GetReceiptPhase() != workcodec.Rejected || got.GetCode() != "execution-not-authorized" {
		t.Fatalf("missing durable rejection: %v", got)
	}
}

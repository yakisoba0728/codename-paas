package executor

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

type testJournal struct {
	receipt   *workcodec.Receipt
	err       error
	fresh     bool
	accepted  int
	finished  *workcodec.Receipt
	finishErr error
}

func (j *testJournal) Accept(context.Context, *workcodec.SignedEnvelope, string) (*workcodec.Receipt, bool, error) {
	j.accepted++
	return j.receipt, j.fresh, j.err
}
func (j *testJournal) Finish(_ context.Context, _ *workcodec.SignedEnvelope, r *workcodec.Receipt, _ string) error {
	j.finished = r
	return j.finishErr
}

type testRuntime struct {
	runtime.RuntimeExecutor
	calls   int
	outcome runtime.Outcome
	err     error
}

func (r *testRuntime) Apply(context.Context, runtime.VerifiedEnvelope) (runtime.Receipt, error) {
	r.calls++
	return runtime.Receipt{Outcome: r.outcome, Resource: runtime.ResourceRef{ID: runtime.ID{1}, Generation: 2}}, r.err
}

var errDenied = errors.New("fixture authorization denied")

func fixtureDeadline(expired bool) time.Time {
	if expired {
		return time.Now().Add(-time.Millisecond)
	}
	return time.Now().Add(time.Second)
}

func TestExecutionBoundary(t *testing.T) {
	for _, tc := range []struct {
		name                                                              string
		mutate                                                            func(*workcodec.SignedEnvelope)
		bindErr, acceptErr, publishErr, recheckErr, finishErr, runtimeErr error
		cached, expired                                                   bool
		calls                                                             int
		mode                                                              func(*workcodec.Receipt) bool
	}{
		{name: "success", calls: 1, mode: func(r *workcodec.Receipt) bool {
			return r.ReceiptPhase == workcodec.Completed && len(r.ResourceIds) == 1
		}},
		{name: "scope", mutate: func(w *workcodec.SignedEnvelope) { w.OrgId = "" }},
		{name: "digest", mutate: func(w *workcodec.SignedEnvelope) { w.WorkDigest = nil }},
		{name: "signature", bindErr: errDenied},
		{name: "accept", acceptErr: errDenied},
		{name: "cached", cached: true},
		{name: "publication", publishErr: errDenied, mode: rejected},
		{name: "revocation", recheckErr: errDenied, mode: rejected},
		{name: "lease expired before runtime", expired: true, mode: rejected},
		{name: "durability", finishErr: errDenied, calls: 1, mode: func(r *workcodec.Receipt) bool { return r.ReceiptPhase == workcodec.Completed }},
		{name: "unknown", runtimeErr: errDenied, calls: 1, mode: func(r *workcodec.Receipt) bool {
			return workcodec.ValidResultUnknown(r) && r.Code == workcodec.ResultUnknownCode
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, cp, w := fixtureEnvelope(t)
			if tc.mutate != nil {
				tc.mutate(w)
			}
			j := &testJournal{err: tc.acceptErr, finishErr: tc.finishErr, fresh: !tc.cached,
				receipt: &workcodec.Receipt{ReceiptPhase: workcodec.Accepted}}
			r := &testRuntime{outcome: runtime.OutcomeObserved, err: tc.runtimeErr}
			e := Executor{Journal: j, Runtime: r, Bind: func(context.Context, *workcodec.SignedEnvelope) (runtime.VerifiedEnvelope, error) {
				return runtime.VerifiedEnvelope{}, tc.bindErr
			}}
			err := e.Run(t.Context(), w, h, cp, "key", func(context.Context) (time.Time, error) {
				return fixtureDeadline(tc.expired), tc.recheckErr
			},
				func(*workcodec.Receipt) error { return tc.publishErr })
			if r.calls != tc.calls {
				t.Fatalf("runtime calls: %d, want %d", r.calls, tc.calls)
			}
			wantErr := tc.mutate != nil || tc.bindErr != nil || tc.acceptErr != nil ||
				tc.publishErr != nil || tc.recheckErr != nil || tc.finishErr != nil || tc.expired
			if (err != nil) != wantErr {
				t.Fatalf("unexpected execution error: %v", err)
			}
			if tc.mode != nil && (j.finished == nil || !tc.mode(j.finished)) {
				t.Fatalf("unexpected durable result: %v", j.finished)
			}
		})
	}
}

func rejected(r *workcodec.Receipt) bool { return r.ReceiptPhase == workcodec.Rejected }

func fixtureEnvelope(t *testing.T) (*workcodec.Hello, *workcodec.HelloResult, *workcodec.SignedEnvelope) {
	t.Helper()
	id := "00000000-0000-4000-8000-000000000001"
	input, err := workcodec.DecodeEnvelopeInput([]byte{0x52, 0})
	if err != nil {
		t.Fatal(err)
	}
	h := &workcodec.Hello{InstallationId: id, OrgId: id, AgentId: id, TargetId: id, TargetKind: 1, Roles: []workcodec.AgentRole{2}, EnrollmentGeneration: 1, TrustGeneration: 1}
	cp := &workcodec.HelloResult{ProtocolVersion: 1, PolicyGeneration: 1}
	w := &workcodec.SignedEnvelope{InstallationId: id, OrgId: id, AgentId: id, TargetId: id, TargetKind: 1, Role: 2, EnrollmentGeneration: 1,
		TrustGeneration: 1, PolicyGeneration: 1, ProtocolVersion: 1, OperationId: id, ResourceId: id, ResourceGeneration: 1, ResourceFence: 1,
		Attempt: 1, Sequence: 1, LeaseFence: 1, Nonce: make([]byte, 32), SigningFormat: 1, Scope: 2, Action: 10, Input: input}
	digest, err := workcodec.InputDigest(input)
	if err != nil {
		t.Fatal(err)
	}
	w.InputDigest = bytes.Clone(digest[:])
	digest, err = workcodec.WorkDigest(w)
	if err != nil {
		t.Fatal(err)
	}
	w.WorkDigest = digest[:]
	return h, cp, w
}

func TestRuntimeWorkBindingRequiresSignature(t *testing.T) {
	_, _, wire := fixtureEnvelope(t)
	id, err := work.ParseID(wire.TargetId)
	if err != nil {
		t.Fatal(err)
	}
	target := runtime.TargetRef{Kind: work.RuntimeDocker, TargetID: id, AgentID: id}
	denied := func(context.Context, string, []byte, []byte) error { return errDenied }
	if _, err := verifyRuntimeWork(t.Context(), wire, target, id, wire.TargetKind, wire.Role, denied); !errors.Is(err, workcodec.ErrWorkDenied) {
		t.Fatalf("rejected signature was accepted: %v", err)
	}
	accepted := func(context.Context, string, []byte, []byte) error { return nil }
	if _, err := verifyRuntimeWork(t.Context(), wire, target, id, wire.TargetKind, wire.Role, accepted); err != nil {
		t.Fatalf("verified work refused: %v", err)
	}
}

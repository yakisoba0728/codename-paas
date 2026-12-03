package signing

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"math"
	"testing"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

type receiptAuthorityFunc func(context.Context, ports.ID, ports.ReceiptLookup) (ports.ReceiptAuthority, error)

func (f receiptAuthorityFunc) ReceiptAuthority(ctx context.Context, org ports.ID, ref ports.ReceiptLookup) (ports.ReceiptAuthority, error) {
	return f(ctx, org, ref)
}

func TestNodeReceiptVerification(t *testing.T) {
	org, node, session, target, resource, operation := receiptID(1), receiptID(2), receiptID(3), receiptID(4), receiptID(5), receiptID(6)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	challenge := work.SessionChallenge(session)
	base := &workcodec.Receipt{
		OperationId: operation.String(), AgentId: node.String(), TargetId: target.String(), Sequence: 12, Step: 3,
		Attempt: 2, LeaseFence: 8, ResourceFence: 9, TrustGeneration: 4, EnrollmentGeneration: 6, ResourceGeneration: 2,
		WorkDigest: make([]byte, 32), ReceiptPhase: workcodec.Completed, ObservedGeneration: 2,
		ResourceIds: []string{resource.String()},
		ReportProof: &workcodec.ReportProof{
			AgentId: node.String(), SessionId: session.String(), KeyId: "registered-key", JournalCounter: 10, ReportSequence: 10,
			SessionChallenge: challenge[:],
		},
	}
	base.WorkDigest[0] = 1
	current := ports.ReceiptAuthority{
		Session:   ports.AgentSessionRef{AgentID: node, SessionID: session, TrustGeneration: 4, EnrollmentGeneration: 6},
		PublicKey: [32]byte(public), KeyID: base.ReportProof.KeyId, Challenge: challenge, TargetID: target,
		Resource: work.ResourceRef{ID: resource, Generation: 2, Fence: 9},
	}
	for _, test := range []receiptCase{
		{name: "completion", phase: "Completed", result: runtime.OutcomeObserved},
		{name: "acceptance", change: asAccepted, phase: "Accepted"},
		{name: "route acceptance includes its bound resource", change: func(r *workcodec.Receipt, a *ports.ReceiptAuthority) {
			r.ReceiptPhase, r.ObservedGeneration, a.Route = workcodec.Accepted, 0, true
		}, phase: "Accepted"},
		{name: "route acceptance cannot name another resource", change: func(r *workcodec.Receipt, a *ports.ReceiptAuthority) {
			r.ReceiptPhase, r.ObservedGeneration, a.Route = workcodec.Accepted, 0, true
			r.ResourceIds = []string{receiptID(7).String()}
		}, failure: errcode.AGENT003},
		{name: "unknown", change: func(r *workcodec.Receipt, a *ports.ReceiptAuthority) {
			asAccepted(r, a)
			r.ReceiptPhase, r.Code = workcodec.ResultUnknown, "result-unknown"
		}, phase: "ResultUnknown", result: runtime.OutcomeUnknown},
		{name: "route unknown", change: func(r *workcodec.Receipt, a *ports.ReceiptAuthority) {
			r.ReceiptPhase, r.ObservedGeneration, r.Code, a.Route = workcodec.ResultUnknown, 0, workcodec.ResultUnknownCode, true
		}, phase: "ResultUnknown", result: runtime.OutcomeUnknown},
		{name: "unknown with an unrelated error code", change: func(r *workcodec.Receipt, a *ports.ReceiptAuthority) {
			asAccepted(r, a)
			r.ReceiptPhase, r.Code = workcodec.ResultUnknown, string(errcode.ROUTE002)
		}, failure: errcode.AGENT003},
		{name: "build cannot report an unknown result", change: func(r *workcodec.Receipt, a *ports.ReceiptAuthority) {
			asAccepted(r, a)
			r.ReceiptPhase, r.Code, a.Build = workcodec.ResultUnknown, workcodec.ResultUnknownCode, true
		}, failure: errcode.AGENT003},
		{name: "rejection", change: func(r *workcodec.Receipt, a *ports.ReceiptAuthority) {
			asAccepted(r, a)
			r.ReceiptPhase, r.Code = workcodec.Rejected, "E-WORK-003"
		}, phase: "Rejected", result: runtime.OutcomeRejected},
		{name: "invalid result code", change: func(r *workcodec.Receipt, _ *ports.ReceiptAuthority) { r.Code = "invalid" }, failure: errcode.AGENT003},
		{name: "forgery", forged: true, failure: errcode.AGENT003},
		{name: "previous enrollment", change: func(r *workcodec.Receipt, _ *ports.ReceiptAuthority) { r.EnrollmentGeneration-- }, failure: errcode.AGENT003},
		{name: "node mismatch", change: func(r *workcodec.Receipt, _ *ports.ReceiptAuthority) { r.AgentId = receiptID(7).String() }, failure: errcode.AGENT003},
		{name: "target mismatch", change: func(r *workcodec.Receipt, _ *ports.ReceiptAuthority) { r.TargetId = receiptID(7).String() }, failure: errcode.AGENT003},
		{name: "fenced", change: func(r *workcodec.Receipt, _ *ports.ReceiptAuthority) { r.ResourceFence-- }, failure: errcode.AGENT003},
		{name: "wrong observation", change: func(r *workcodec.Receipt, _ *ports.ReceiptAuthority) { r.ResourceIds = []string{receiptID(7).String()} }, failure: errcode.AGENT003},
		{name: "wrong generation", change: func(r *workcodec.Receipt, _ *ports.ReceiptAuthority) { r.ObservedGeneration++ }, failure: errcode.AGENT003},
		{name: "different challenge", change: func(r *workcodec.Receipt, _ *ports.ReceiptAuthority) {
			r.ReportProof.SessionChallenge = make([]byte, 32)
		}, failure: errcode.AGENT003},
		{name: "unknown key", change: func(r *workcodec.Receipt, _ *ports.ReceiptAuthority) { r.ReportProof.KeyId = "another" }, failure: errcode.AGENT003},
		{name: "invalid counter", change: func(r *workcodec.Receipt, _ *ports.ReceiptAuthority) { r.ReportProof.JournalCounter++ }, failure: errcode.AGENT003},
		{name: "invalid sequence", change: func(r *workcodec.Receipt, _ *ports.ReceiptAuthority) { r.Sequence = math.MaxUint64 }, failure: errcode.AGENT003},
		{name: "no phase", change: func(r *workcodec.Receipt, _ *ports.ReceiptAuthority) { r.ReceiptPhase = workcodec.UnspecifiedReceipt }, failure: errcode.AGENT003},
		{name: "no resource", change: func(_ *workcodec.Receipt, a *ports.ReceiptAuthority) { a.Resource.ID = work.ID{} }, failure: errcode.AGENT003},
		{name: "acceptance with observations", change: func(r *workcodec.Receipt, _ *ports.ReceiptAuthority) { r.ReceiptPhase = workcodec.Accepted }, failure: errcode.AGENT003},
		{name: "unavailable", unavailable: true, failure: errcode.PLATFORM002},
	} {
		t.Run(test.name, func(t *testing.T) {
			runReceiptCase(t, org, base, current, private, test)
		})
	}
}

type receiptCase struct {
	name        string
	change      func(*workcodec.Receipt, *ports.ReceiptAuthority)
	failure     error
	forged      bool
	unavailable bool
	phase       string
	result      runtime.Outcome
}

func runReceiptCase(t *testing.T, org work.ID, base *workcodec.Receipt, current ports.ReceiptAuthority, private ed25519.PrivateKey, test receiptCase) {
	t.Helper()
	operation, _ := work.ParseID(base.OperationId)
	session := current.Session.SessionID
	message, authority := workcodec.Clone(base), current
	if test.change != nil {
		test.change(message, &authority)
	}
	input, err := workcodec.SigningInput(message)
	if err != nil {
		t.Fatal(err)
	}
	message.ReportProof.Signature = ed25519.Sign(private, input)
	if test.forged {
		message.ReportProof.Signature[0] ^= 1
	}
	raw, err := workcodec.Canonical(message)
	if err != nil {
		t.Fatal(err)
	}
	source := receiptAuthorityFunc(func(_ context.Context, id ports.ID, ref ports.ReceiptLookup) (ports.ReceiptAuthority, error) {
		if id != org || ref.OperationID != ports.OperationID(operation) || ref.ReportSequence != 10 || ref.SessionID != session {
			t.Fatal("receipt lookup dropped the report scope")
		}
		if test.unavailable {
			return ports.ReceiptAuthority{}, errcode.PLATFORM002
		}
		return authority, nil
	})
	verified, err := (NodeReceipts{Authorities: source}).VerifyReceipt(t.Context(), org, raw)
	if !errors.Is(err, test.failure) {
		t.Fatalf("verification error = %v, want %v", err, test.failure)
	}
	if err != nil {
		return
	}
	digest, err := workcodec.ReceiptDigest(message)
	if err != nil || verified.Phase != test.phase || verified.Receipt.Result.Outcome != test.result ||
		verified.Report.Digest != digest || verified.Report.Session != current.Session ||
		verified.Fence.Attempt != 2 || verified.Fence.Token != 8 || verified.Receipt.Result.Resource != current.Resource {
		t.Fatalf("verified report did not preserve claims: %+v", verified)
	}
	if test.result == runtime.OutcomeUnknown && verified.Receipt.Result.Code != workcodec.ResultUnknownCode {
		t.Fatalf("unknown result was recorded with code %q", verified.Receipt.Result.Code)
	}
}

func TestNodeReceiptMalformed(t *testing.T) {
	if _, err := (NodeReceipts{}).VerifyReceipt(t.Context(), work.ID{}, nil); !errors.Is(err, errcode.PLATFORM001) {
		t.Fatal(err)
	}
	v := NodeReceipts{Authorities: receiptAuthorityFunc(func(context.Context, ports.ID, ports.ReceiptLookup) (ports.ReceiptAuthority, error) {
		t.Fatal("malformed input reached database")
		return ports.ReceiptAuthority{}, nil
	})}
	for _, raw := range [][]byte{nil, {255}, {0x2a, 0x00}} {
		if _, err := v.VerifyReceipt(t.Context(), receiptID(1), raw); !errors.Is(err, errcode.AGENT003) {
			t.Fatal(err)
		}
	}
}

func receiptID(tail byte) work.ID { return work.ID{6: 0x40, 8: 0x80, 15: tail} }

func asAccepted(r *workcodec.Receipt, _ *ports.ReceiptAuthority) {
	r.ObservedGeneration, r.ResourceIds, r.ReceiptPhase = 0, nil, workcodec.Accepted
}

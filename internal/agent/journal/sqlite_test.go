package journal

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/workcodec"
)

const agentID = "00000000-0000-4000-8000-000000000003"
const targetID = "00000000-0000-4000-8000-000000000004"
const resourceID = "00000000-0000-4000-8000-000000000005"
const operationID = "00000000-0000-4000-8000-000000000006"
const secondID = "00000000-0000-4000-8000-000000000007"

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func envelope() *workcodec.SignedEnvelope {
	return &workcodec.SignedEnvelope{AgentId: agentID, TargetId: targetID, ResourceId: resourceID, OperationId: operationID,
		Step: 1, Sequence: 1, WorkDigest: bytes.Repeat([]byte{1}, 32), TrustGeneration: 1, EnrollmentGeneration: 1,
		ResourceGeneration: 1, ResourceFence: 1, LeaseFence: 1, Attempt: 1}
}

func TestJournalRecoversUnknownEffect(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "journal.sqlite")
	j, err := Open(ctx, path, agentID)
	check(t, err)
	first, err := j.Snapshot(ctx)
	check(t, err)
	w := envelope()
	r, fresh, err := j.Accept(ctx, w, "key")
	check(t, err)
	if !fresh || r.ReceiptPhase != workcodec.Accepted {
		t.Fatal("effect not accepted")
	}
	other := workcodec.Clone(w)
	other.OperationId, other.ResourceGeneration, other.ResourceFence = secondID, 2, 2
	if _, _, err := j.Accept(ctx, other, "key"); !errors.Is(err, workcodec.ErrWorkFenced) {
		t.Fatal(err)
	}
	check(t, j.Close())

	j, err = Open(ctx, path, agentID)
	check(t, err)
	defer func() { check(t, j.Close()) }()
	r, fresh, err = j.Accept(ctx, w, "key")
	check(t, err)
	if fresh || r.ReceiptPhase != workcodec.ResultUnknown {
		t.Fatal("interrupted effect was reapplied")
	}
	state, err := j.Snapshot(ctx)
	check(t, err)
	if state.Instance != first.Instance || state.Counter != 2 {
		t.Fatalf("invalid head: %#v", state)
	}
	_, fresh, err = j.Accept(ctx, w, "key")
	check(t, err)
	if fresh {
		t.Fatal("uncertain effect accepted")
	}
	if _, _, err := j.Accept(ctx, other, "key"); !errors.Is(err, workcodec.ErrWorkFenced) {
		t.Fatal(err)
	}
	if _, err := Open(ctx, path, targetID); !errors.Is(err, workcodec.ErrJournalDiverged) {
		t.Fatal(err)
	}
	if _, err := Open(ctx, "relative.sqlite", agentID); err == nil {
		t.Fatal("relative path accepted")
	}
}

func TestRetryAndLocalFences(t *testing.T) {
	ctx := t.Context()
	j, err := Open(ctx, filepath.Join(t.TempDir(), "journal.sqlite"), agentID)
	check(t, err)
	defer func() { check(t, j.Close()) }()
	w := envelope()
	r, _, err := j.Accept(ctx, w, "key")
	check(t, err)
	r.ReceiptPhase = workcodec.Rejected
	check(t, j.Finish(ctx, w, r, "key"))
	if err := j.Finish(ctx, w, r, "key"); !errors.Is(err, workcodec.ErrWorkFenced) {
		t.Fatal(err)
	}

	r, fresh, err := j.Accept(ctx, w, "key")
	check(t, err)
	if fresh || r.ReceiptPhase != workcodec.Rejected {
		t.Fatal("exact rejection was retried")
	}
	next := workcodec.Clone(w)
	next.Sequence, next.Attempt, next.ResourceFence, next.LeaseFence = 2, 2, 2, 2
	r, fresh, err = j.Accept(ctx, next, "key")
	check(t, err)
	if !fresh || r.Attempt != 2 {
		t.Fatal("confirmed non-effect was not retried")
	}
	r.ReceiptPhase = workcodec.Completed
	check(t, j.Finish(ctx, next, r, "key"))
	newer := workcodec.Clone(next)
	newer.Attempt, newer.ResourceFence = 3, 3
	prior, fresh, err := j.Accept(ctx, newer, "key")
	check(t, err)
	if fresh || prior.Attempt != 2 || prior.ReceiptPhase != workcodec.Completed {
		t.Fatal("completed effect did not retain its original receipt")
	}
	for _, change := range []func(*workcodec.SignedEnvelope){
		func(w *workcodec.SignedEnvelope) { w.Attempt -= 1 },
		func(w *workcodec.SignedEnvelope) { w.Attempt += 2 },
		func(w *workcodec.SignedEnvelope) { w.WorkDigest = make([]byte, 32) },
		func(w *workcodec.SignedEnvelope) { w.LeaseFence -= 1 },
		func(w *workcodec.SignedEnvelope) { w.ResourceFence -= 1 },
		func(w *workcodec.SignedEnvelope) { w.ResourceGeneration -= 1 },
	} {
		stale := workcodec.Clone(newer)
		change(stale)
		if _, _, err := j.Accept(ctx, stale, "key"); !errors.Is(err, workcodec.ErrWorkFenced) {
			t.Fatal(err)
		}
	}
}

func TestCheckpointAndAckFloors(t *testing.T) {
	ctx := t.Context()
	j, err := Open(ctx, filepath.Join(t.TempDir(), "journal.sqlite"), agentID)
	check(t, err)
	defer func() { check(t, j.Close()) }()
	w := envelope()
	_, _, err = j.Accept(ctx, w, "key")
	check(t, err)
	head, err := j.Snapshot(ctx)
	check(t, err)
	cp := &workcodec.HelloResult{TrustGeneration: 1, LastReceiptSequence: 1,
		ExpectedJournalCounter: 1, ExpectedJournalDigest: head.Digest,
		ResourceWatermarks: []*workcodec.Watermark{{ResourceId: resourceID, MaxGeneration: 1}}}
	check(t, j.Match(ctx, cp))
	check(t, j.ConfirmCheckpoint(ctx, cp))
	missing := workcodec.Clone(cp)
	missing.ResourceWatermarks = nil
	proof, err := j.Regression(ctx, missing)
	check(t, err)
	if proof.GetPreviousCheckpoint() == nil {
		t.Fatal("checkpoint watermark loss did not yield proof")
	}
	missing.TrustGeneration++
	proof, err = j.Regression(ctx, missing)
	check(t, err)
	if proof != nil {
		t.Fatal("older trust generation leaked into checkpoint floor")
	}

	ack := &workcodec.ReceiptAck{TrustGeneration: 1, CommittedReportSequence: 2, ResourceWatermarks: cp.ResourceWatermarks}
	check(t, j.ConfirmAck(ctx, ack))
	proof, err = j.Regression(ctx, cp)
	check(t, err)
	if proof.GetPreviousAck().GetCommittedReportSequence() != 2 {
		t.Fatal("ACK evidence lost")
	}
	for _, change := range []func(*workcodec.HelloResult){
		func(h *workcodec.HelloResult) { h.ExpectedJournalCounter = 2 },
		func(h *workcodec.HelloResult) { h.ExpectedJournalDigest = make([]byte, 32) },
		func(h *workcodec.HelloResult) { h.LastReceiptSequence = 2 },
		func(h *workcodec.HelloResult) { h.ResourceWatermarks[0].MaxGeneration = 2 },
		func(h *workcodec.HelloResult) { h.ResourceWatermarks[0].ResourceId = secondID },
	} {
		stale := workcodec.Clone(cp)
		change(stale)
		if err := j.Match(ctx, stale); !errors.Is(err, workcodec.ErrJournalDiverged) {
			t.Fatal(err)
		}
	}
}

func TestLastAppliedExcludesFailedAndPendingReleases(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "journal.sqlite")
	j, err := Open(ctx, path, agentID)
	check(t, err)
	t.Cleanup(func() { check(t, j.Close()) })
	resource, err := work.ParseID(resourceID)
	check(t, err)
	first := envelope()
	first.Input, err = workcodec.DecodeEnvelopeInput(append([]byte{0x0a, 0x26, 0x1a, 0x24}, secondID...))
	check(t, err)
	r, _, err := j.Accept(ctx, first, "key")
	check(t, err)
	applied, err := j.LastApplied(ctx, resource)
	check(t, err)
	if applied.Generation != 0 {
		t.Fatalf("수락 기록이 적용으로 관측됨: %+v", applied)
	}
	r.ReceiptPhase = workcodec.Completed
	check(t, j.Finish(ctx, first, r, "key"))
	success, err := j.LastApplied(ctx, resource)
	check(t, err)
	if success.Generation != 1 || success.RevisionID.String() != secondID ||
		success.OperationID.String() != operationID || success.Step != 1 || success.WorkDigest != work.Digest(first.WorkDigest) {
		t.Fatalf("마지막 성공 단계: %+v", success)
	}
	next := workcodec.Clone(first)
	next.Step, next.Sequence, next.ResourceGeneration, next.ResourceFence = 2, 2, 2, 2
	next.WorkDigest[0]++
	r, _, err = j.Accept(ctx, next, "key")
	check(t, err)
	r.ReceiptPhase = workcodec.Rejected
	check(t, j.Finish(ctx, next, r, "key"))
	applied, err = j.LastApplied(ctx, resource)
	check(t, err)
	if applied != success {
		t.Fatalf("거부가 마지막 성공 단계를 바꿈: %+v", applied)
	}
	retire := workcodec.Clone(next)
	retire.Step, retire.Sequence, retire.ResourceGeneration, retire.ResourceFence = 3, 3, 3, 3
	retire.WorkDigest[0]++
	retire.Input, err = workcodec.DecodeEnvelopeInput(append([]byte{0x1a, 0x26, 0x1a, 0x24}, secondID...))
	check(t, err)
	r, _, err = j.Accept(ctx, retire, "key")
	check(t, err)
	r.ReceiptPhase = workcodec.Completed
	check(t, j.Finish(ctx, retire, r, "key"))
	applied, err = j.LastApplied(ctx, resource)
	check(t, err)
	if applied.Generation != 3 || applied.Step != 3 || applied.RevisionID != (work.ID{}) {
		t.Fatalf("은퇴 뒤 슬롯 상태: %+v", applied)
	}
}

func TestEnvelopeEvidenceFollowsResourceAndEnrollment(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "journal.sqlite")
	j, err := Open(ctx, path, agentID)
	check(t, err)
	w := envelope()
	w.Signature = bytes.Repeat([]byte{1}, 64)
	w.ResourceGeneration = 3
	_, _, err = j.Accept(ctx, w, "key")
	check(t, err)
	check(t, j.Close())

	j, err = Open(ctx, path, agentID)
	check(t, err)
	defer func() { check(t, j.Close()) }()
	hello := &workcodec.HelloResult{TrustGeneration: 1, EnrollmentGeneration: 1,
		ResourceWatermarks: []*workcodec.Watermark{{ResourceId: resourceID, MaxGeneration: 2}}}
	proof, err := j.Regression(ctx, hello)
	check(t, err)
	if prior := proof.GetPreviousEnvelope(); !workcodec.Equal(prior, w) || proof.LastReceiptSequence != 0 {
		t.Fatal("signed resource floor did not survive reopening the journal")
	}
	hello.ResourceWatermarks[0].ResourceId = secondID
	proof, err = j.Regression(ctx, hello)
	check(t, err)
	if proof != nil {
		t.Fatal("the watermark of a different resource was compared")
	}
	hello.ResourceWatermarks[0].ResourceId = resourceID
	hello.EnrollmentGeneration++
	proof, err = j.Regression(ctx, hello)
	check(t, err)
	if proof != nil {
		t.Fatal("a past enrollment supplied evidence for the current identity")
	}
}

func TestJournalAcceptsAuthorizedHeldRetry(t *testing.T) {
	for _, prior := range []string{"missing", "accepted", "unknown"} {
		t.Run(prior, func(t *testing.T) { acceptsHeldRetry(t, prior) })
	}
}

func acceptsHeldRetry(t *testing.T, prior string) {
	t.Helper()
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "journal.sqlite")
	j, err := Open(ctx, path, agentID)
	check(t, err)
	t.Cleanup(func() { check(t, j.Close()) })
	w := envelope()
	next := workcodec.Clone(w)
	next.Attempt, next.Sequence, next.LeaseFence = 2, 2, 2
	if prior != "missing" {
		receipt, _, err := j.Accept(ctx, w, "key")
		check(t, err)
		if _, _, err := j.Accept(ctx, next, "key"); !errors.Is(err, workcodec.ErrWorkFenced) {
			t.Fatalf("retry while the predecessor is executing: %v", err)
		}
		if prior == "unknown" {
			receipt.ReceiptPhase = workcodec.ResultUnknown
			receipt.Code = workcodec.ResultUnknownCode
			check(t, j.Finish(ctx, w, receipt, "key"))
		} else {
			check(t, j.Close())
			j, err = Open(ctx, path, agentID)
			check(t, err)
		}
	}
	receipt, fresh, err := j.Accept(ctx, next, "key")
	check(t, err)
	if !fresh || receipt.Attempt != 2 || receipt.ReceiptPhase != workcodec.Accepted {
		t.Fatalf("retry = %v, fresh = %v", receipt, fresh)
	}
	if prior == "accepted" {
		predecessor, err := receiptAt(ctx, j.db, 2)
		check(t, err)
		if predecessor.Attempt != 1 || predecessor.ReceiptPhase != workcodec.ResultUnknown {
			t.Fatalf("predecessor = %v", predecessor)
		}
	}
}

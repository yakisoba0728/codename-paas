package journal

import (
	"path/filepath"
	"testing"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

func TestKubernetesCandidateBecomesAppliedOnlyAfterShift(t *testing.T) {
	ctx := t.Context()
	j, err := Open(ctx, filepath.Join(t.TempDir(), "journal.sqlite"), agentID)
	check(t, err)
	t.Cleanup(func() { check(t, j.Close()) })
	resource, err := work.ParseID(resourceID)
	check(t, err)
	operation, err := work.ParseID(operationID)
	check(t, err)
	prepare := envelope()
	prepare.Input, err = workcodec.DecodeEnvelopeInput(append([]byte{0x0a, 0x26, 0x1a, 0x24}, secondID...))
	check(t, err)
	prepare.Input.GetEnsureRevision().KubernetesStage = workcodec.KubernetesPrepare
	receipt, _, err := j.Accept(ctx, prepare, "key")
	check(t, err)
	pending, err := j.CandidateWork(ctx)
	check(t, err)
	if len(pending) != 0 {
		t.Fatalf("pending work appeared as a settled candidate: %+v", pending)
	}
	receipt.ReceiptPhase, receipt.ObservedGeneration = workcodec.Completed, prepare.ResourceGeneration
	check(t, j.Finish(ctx, prepare, receipt, "key"))
	prepared := work.ResourceRef{ID: resource, Generation: 1, Fence: 1}
	candidates, err := j.CandidateWork(ctx)
	check(t, err)
	want := runtime.CandidateWork{Resource: prepared, Applied: runtime.AppliedResource{
		OperationID: operation, Step: 1, Generation: 1, WorkDigest: work.Digest(prepare.WorkDigest),
	}}
	if len(candidates) != 1 || candidates[0] != want {
		t.Fatalf("prepared candidates=%+v, want %+v", candidates, want)
	}
	applied, err := j.AppliedResources(ctx)
	check(t, err)
	if len(applied) != 0 {
		t.Fatalf("preparation published an applied resource: %+v", applied)
	}

	shift := workcodec.Clone(prepare)
	shift.Step, shift.Sequence, shift.ResourceFence = 2, 2, 2
	shift.WorkDigest[0]++
	shift.Input.GetEnsureRevision().KubernetesStage = workcodec.KubernetesShift
	receipt, _, err = j.Accept(ctx, shift, "key")
	check(t, err)
	receipt.ReceiptPhase, receipt.ObservedGeneration = workcodec.Completed, shift.ResourceGeneration
	check(t, j.Finish(ctx, shift, receipt, "key"))
	applied, err = j.AppliedResources(ctx)
	check(t, err)
	prepared.Fence = 2
	if len(applied) != 1 || applied[0] != prepared {
		t.Fatalf("applied resources=%+v, want %+v", applied, prepared)
	}
	candidates, err = j.CandidateWork(ctx)
	check(t, err)
	if len(candidates) != 0 {
		t.Fatalf("applied work still appeared as a candidate: %+v", candidates)
	}
}

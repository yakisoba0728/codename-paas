package journal

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/codename-dev/codename/internal/workcodec"
)

func TestNewOperationHonorsEachDurableResourceFloor(t *testing.T) {
	for _, tc := range []struct {
		name              string
		generation, fence uint64
		want              error
	}{
		{"stale generation", 1, 3, workcodec.ErrWorkFenced},
		{"stale resource fence", 3, 1, workcodec.ErrWorkFenced},
		{"conflicting work at both floors", 2, 2, workcodec.ErrWorkFenced},
		{"same generation with higher fence", 2, 3, nil},
		{"higher generation with same fence", 3, 2, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			j, err := Open(ctx, filepath.Join(t.TempDir(), "journal.sqlite"), agentID)
			check(t, err)
			t.Cleanup(func() { check(t, j.Close()) })

			w := envelope()
			w.ResourceGeneration, w.ResourceFence = 2, 2
			r, fresh, err := j.Accept(ctx, w, "key")
			check(t, err)
			if !fresh {
				t.Fatal("baseline effect was not accepted")
			}
			r.ReceiptPhase = workcodec.Completed
			check(t, j.Finish(ctx, w, r, "key"))
			before, err := j.Snapshot(ctx)
			check(t, err)

			next := workcodec.Clone(w)
			next.OperationId, next.Sequence = secondID, 2
			next.ResourceGeneration, next.ResourceFence = tc.generation, tc.fence
			next.WorkDigest[0]++
			receipt, fresh, err := j.Accept(ctx, next, "key")
			if !errors.Is(err, tc.want) || fresh != (tc.want == nil) {
				t.Fatalf("candidate accepted = %t, error = %v, want %v", fresh, err, tc.want)
			}
			if tc.want == nil && receipt.GetReceiptPhase() != workcodec.Accepted {
				t.Fatalf("missing acceptance receipt: %v", receipt)
			}
			after, err := j.Snapshot(ctx)
			check(t, err)
			wantCounter := before.Counter
			if tc.want == nil {
				wantCounter++
			}
			if after.Counter != wantCounter {
				t.Fatalf("journal counter = %d, want %d", after.Counter, wantCounter)
			}
		})
	}
}

func TestCheckpointConfirmsEveryResourceAndAcceptsEqualWatermarks(t *testing.T) {
	ctx := t.Context()
	j, err := Open(ctx, filepath.Join(t.TempDir(), "journal.sqlite"), agentID)
	check(t, err)
	t.Cleanup(func() { check(t, j.Close()) })
	cp := &workcodec.HelloResult{TrustGeneration: 1, LastReceiptSequence: 7, ResourceWatermarks: []*workcodec.Watermark{
		{ResourceId: resourceID, MaxGeneration: 3},
		{ResourceId: secondID, MaxGeneration: 4},
	}}
	check(t, j.ConfirmCheckpoint(ctx, cp))
	proof, err := j.Regression(ctx, cp)
	check(t, err)
	if proof != nil {
		t.Fatalf("matching checkpoint treated as history regression: %v", proof)
	}

	lower := workcodec.Clone(cp)
	lower.ResourceWatermarks[1].MaxGeneration--
	proof, err = j.Regression(ctx, lower)
	check(t, err)
	if got := proof.GetPreviousCheckpoint().GetResourceWatermarks(); len(got) != 2 || got[1].MaxGeneration != 4 {
		t.Fatalf("missing stored evidence for the second resource: %v", proof)
	}
}

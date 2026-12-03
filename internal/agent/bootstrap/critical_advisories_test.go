package bootstrap

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/agent/executor"
	"github.com/codename-dev/codename/internal/agent/journal"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

const (
	advisoryNode    = "00000000-0000-4000-8000-000000000001"
	currentWork     = "00000000-0000-4000-8000-00000000000a"
	staleWork       = "00000000-0000-4000-8000-00000000000b"
	zeroGenWork     = "00000000-0000-4000-8000-00000000000c"
	currentGen      = 2
	currentFence    = 2
	staleGen        = 1
	newerStaleFence = 3
)

// advisoryJournal counts the executor calls that reach the agent's SQLite journal.
type advisoryJournal struct {
	*journal.Journal
	accepts, finishes int
}

func (j *advisoryJournal) Accept(ctx context.Context, w *workcodec.SignedEnvelope, key string) (*workcodec.Receipt, bool, error) {
	j.accepts++
	return j.Journal.Accept(ctx, w, key)
}

func (j *advisoryJournal) Finish(ctx context.Context, w *workcodec.SignedEnvelope, r *workcodec.Receipt, key string) error {
	j.finishes++
	return j.Journal.Finish(ctx, w, r, key)
}

type advisoryRuntime struct {
	runtime.RuntimeExecutor
	calls int
}

func (r *advisoryRuntime) Apply(context.Context, runtime.VerifiedEnvelope) (runtime.Receipt, error) {
	r.calls++
	return runtime.Receipt{Outcome: runtime.OutcomeObserved}, nil
}

// effects counts what one executor run reached: signature binding, journal acceptance and finish, runtime calls.
type effects struct{ binds, accepts, finishes, runtime int }

// generationFixture wires the executor to the agent's SQLite journal with counting binding and runtime.
type generationFixture struct {
	t         *testing.T
	journal   *advisoryJournal
	runtime   *advisoryRuntime
	executor  executor.Executor
	binds     int
	published *workcodec.Receipt
}

func newGenerationFixture(t *testing.T) *generationFixture {
	t.Helper()
	local, err := journal.Open(t.Context(), filepath.Join(t.TempDir(), "journal.sqlite"), advisoryNode)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := local.Close(); err != nil {
			t.Error(err)
		}
	})
	f := &generationFixture{t: t, journal: &advisoryJournal{Journal: local}, runtime: &advisoryRuntime{}}
	f.executor = executor.Executor{Journal: f.journal, Runtime: f.runtime, Bind: f.bind}
	return f
}

func (f *generationFixture) bind(context.Context, *workcodec.SignedEnvelope) (runtime.VerifiedEnvelope, error) {
	f.binds++
	return runtime.VerifiedEnvelope{}, nil
}

func (f *generationFixture) effects() effects {
	return effects{f.binds, f.journal.accepts, f.journal.finishes, f.runtime.calls}
}

// run executes w and returns what it reached and the receipt it published.
func (f *generationFixture) run(w *workcodec.SignedEnvelope) (effects, *workcodec.Receipt, error) {
	before := f.effects()
	f.published = nil
	hello := &workcodec.Hello{InstallationId: advisoryNode, OrgId: advisoryNode, AgentId: advisoryNode, TargetId: advisoryNode,
		TargetKind: 1, Roles: []workcodec.AgentRole{2}, EnrollmentGeneration: 1, TrustGeneration: 1}
	checkpoint := &workcodec.HelloResult{ProtocolVersion: 1, PolicyGeneration: 1}
	err := f.executor.Run(f.t.Context(), w, hello, checkpoint, "key", func(context.Context) (time.Time, error) { return time.Now().Add(30 * time.Second), nil },
		func(receipt *workcodec.Receipt) error { f.published = receipt; return nil })
	after := f.effects()
	return effects{after.binds - before.binds, after.accepts - before.accepts, after.finishes - before.finishes,
		after.runtime - before.runtime}, f.published, err
}

func (f *generationFixture) head() workcodec.JournalHead {
	f.t.Helper()
	head, err := f.journal.Snapshot(f.t.Context())
	if err != nil {
		f.t.Fatal(err)
	}
	return head
}

func completedAt(r *workcodec.Receipt, generation uint64) bool {
	return r != nil && r.ReceiptPhase == workcodec.Completed && r.ResourceGeneration == generation
}

// sealedWork returns signed work for one resource generation with valid input and work digests.
func sealedWork(t *testing.T, operation string, generation, fence uint64) *workcodec.SignedEnvelope {
	t.Helper()
	input, err := workcodec.DecodeEnvelopeInput([]byte{0x52, 0})
	if err != nil {
		t.Fatal(err)
	}
	w := &workcodec.SignedEnvelope{InstallationId: advisoryNode, OrgId: advisoryNode, AgentId: advisoryNode,
		TargetId: advisoryNode, TargetKind: 1, Role: 2, EnrollmentGeneration: 1, TrustGeneration: 1, PolicyGeneration: 1,
		ProtocolVersion: 1, OperationId: operation, ResourceId: advisoryNode, ResourceGeneration: generation,
		ResourceFence: fence, Attempt: 1, Sequence: 1, LeaseFence: 1, Nonce: make([]byte, 32), SigningFormat: 1, Scope: 2,
		Action: 10, Input: input}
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
	return w
}

// TestCriticalAdvisoryStaleGeneration runs signed work through the executor and the agent's SQLite journal.
func TestCriticalAdvisoryStaleGeneration(t *testing.T) {
	t.Run("CT-GEN-01/GHSA-9f4v-6m79-92m8", func(t *testing.T) {
		f := newGenerationFixture(t)
		current := sealedWork(t, currentWork, currentGen, currentFence)
		if got, _, err := f.run(current); err != nil || got != (effects{1, 1, 1, 1}) {
			t.Fatalf("current generation: %v, effects %+v", err, got)
		}
		head := f.head()
		stale, _, staleErr := f.run(sealedWork(t, staleWork, staleGen, newerStaleFence))
		if !errors.Is(staleErr, workcodec.ErrWorkFenced) || stale != (effects{binds: 1, accepts: 1}) {
			t.Fatalf("stale generation: %v, effects %+v", staleErr, stale)
		}
		if after := f.head(); after.Counter != head.Counter || !bytes.Equal(after.Digest, head.Digest) {
			t.Fatalf("stale generation changed the journal head %d -> %d", head.Counter, after.Counter)
		}
		replay, receipt, err := f.run(current)
		if err != nil || replay != (effects{binds: 1, accepts: 1}) || !completedAt(receipt, currentGen) {
			t.Fatalf("current receipt after the stale work: %v, effects %+v, receipt %v", err, replay, receipt)
		}
		zero, _, zeroErr := f.run(sealedWork(t, zeroGenWork, 0, newerStaleFence))
		if !errors.Is(zeroErr, workcodec.ErrWorkDenied) || zero != (effects{}) {
			t.Fatalf("generation 0: %v, effects %+v", zeroErr, zero)
		}
		t.Logf("generation %d work with a valid digest and fence %d rejected by the SQLite journal with %q after bind; "+
			"runtime calls and journal finish 0; journal head %d unchanged; generation %d receipt still %s; "+
			"generation 0 work denied with %q; bind, journal and runtime calls 0", staleGen, newerStaleFence, staleErr,
			head.Counter, currentGen, receipt.ReceiptPhase, zeroErr)
	})
}

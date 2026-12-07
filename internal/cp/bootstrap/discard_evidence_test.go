package bootstrap

import (
	"crypto/ed25519"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/releases"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

type discardFixture struct {
	installation work.ID
	step         postgres.ManagedStepEvidence
	public       [32]byte
	private      ed25519.PrivateKey
	server       work.ID
}

func newDiscardFixture(t *testing.T) discardFixture {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	f := discardFixture{installation: restartEvidenceID(1), public: [32]byte(public), private: private, server: restartEvidenceID(0x30)}
	f.step = postgres.ManagedStepEvidence{
		Action: "planAppDeploy", Project: restartEvidenceID(2), Environment: restartEvidenceID(3), Resource: restartEvidenceID(4),
		Application: restartEvidenceID(13), Service: restartEvidenceID(5), Placement: restartEvidenceID(6), Revision: restartEvidenceID(7),
		Target: restartEvidenceID(8), Agent: restartEvidenceID(9), ImageDigest: work.Digest{1},
		Enrollment: 2, Fence: 20, Stage: postgres.StageDrain, LogicalStep: 7,
		Limits: releases.Limits{MinReady: 10 * time.Second, DrainTimeout: 30 * time.Second},
		Lease: ports.LeaseFence{Key: ports.StepKey{OrganizationID: restartEvidenceID(10), OperationID: ports.OperationID(restartEvidenceID(11)),
			Step: 7, TrustGeneration: 1}},
	}
	f.step.Input = f.input(t, f.step.Revision, 0, true)
	return f
}

func (f discardFixture) dockerStep(revision work.ID, ordinal uint64, stage postgres.RolloutStage) postgres.DockerStep {
	return postgres.DockerStep{
		Project: f.step.Project, Environment: f.step.Environment, Application: f.step.Application, Resource: f.step.Resource,
		Service: f.step.Service, Revision: revision, Placement: f.step.Placement, Agent: f.step.Agent, Target: f.step.Target,
		Slot: 1, Port: 8080, Repository: "registry.example.com/example/app", ImageDigest: f.step.ImageDigest, Generation: 1,
		RestartOrdinal: ordinal, Stage: stage, Limits: f.step.Limits,
	}
}

func (f discardFixture) input(t *testing.T, revision work.ID, ordinal uint64, retire bool) []byte {
	t.Helper()
	raw, _, err := f.work(revision, ordinal, retire, f.step.Lease.Key)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (f discardFixture) work(revision work.ID, ordinal uint64, retire bool, key ports.StepKey) ([]byte, work.Digest, error) {
	if retire {
		return prepareDockerInput(f.installation, key, f.dockerStep(revision, ordinal, postgres.StageDrain),
			retiredInstance{Revision: revision, Ordinal: ordinal})
	}
	return prepareDockerInput(f.installation, key, f.dockerStep(revision, ordinal, postgres.StagePrepare), retiredInstance{})
}

// receipt signs a completed node report for work of an operation at a step and fence.
func (f discardFixture) receipt(t *testing.T, operation work.ID, step work.StepNumber, fence uint64, revision work.ID, ordinal uint64,
	retire bool) postgres.RestartReceipt {
	t.Helper()
	key := f.step.Lease.Key
	key.OperationID, key.Step = ports.OperationID(operation), step
	input, digest, err := f.work(revision, ordinal, retire, key)
	if err != nil {
		t.Fatal(err)
	}
	receipt := &agentwire.Receipt{
		OperationId: operation.String(), Step: uint32(step), Sequence: 1, Attempt: 1, LeaseFence: 1,
		ReceiptPhase: agentwire.Completed, WorkDigest: digest[:], ObservedGeneration: 1,
		ResourceGeneration: 1, ResourceFence: fence, ResourceIds: []string{f.step.Resource.String()},
		AgentId: f.step.Agent.String(), TargetId: f.step.Target.String(),
		TrustGeneration: uint64(key.TrustGeneration), EnrollmentGeneration: f.step.Enrollment,
		ReportProof: &agentwire.ReportProof{AgentId: f.step.Agent.String(), SessionId: restartEvidenceID(12).String(),
			KeyId: "node-key", JournalCounter: 1, ReportSequence: 1},
	}
	raw, err := agentwire.SigningInput(receipt)
	if err != nil {
		t.Fatal(err)
	}
	return postgres.RestartReceipt{Input: input, SigningBytes: raw, Signature: ed25519.Sign(f.private, raw)}
}

func (f discardFixture) prepared(t *testing.T) postgres.RestartReceipt {
	return f.receipt(t, work.ID(f.step.Lease.Key.OperationID), 4, 19, f.step.Revision, 0, false)
}

func (f discardFixture) route(t *testing.T, backends ...runtime.RouteWorkBackend) []byte {
	t.Helper()
	shift := postgres.DockerRouteShift{ID: restartEvidenceID(0x50), Group: restartEvidenceID(0x51), Host: "app.example.test", Profile: "edge"}
	raw, _, err := dockerRouteInput(shift, backends, work.Digest{})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (f discardFixture) backend(revision work.ID, target work.ID) runtime.RouteWorkBackend {
	backend := runtime.RouteWorkBackend{Server: f.server, Address: netip.MustParseAddrPort("10.0.0.8:31000")}
	if revision != (work.ID{}) {
		backend.Revision, backend.Placement, backend.Target = revision, f.step.Placement, target
	}
	return backend
}

func (f discardFixture) decide(receipts []postgres.RestartReceipt, history []instanceEvent, routes postgres.DiscardRouteRecord) bool {
	retired, ok := discardEvidence(f.installation, f.step, f.public, receipts, history, routes)
	return ok && retired == (retiredInstance{Revision: f.step.Revision, Ordinal: f.step.RestartOrdinal})
}

// failedPrepare signs this operation's Prepare completion with a failure code.
func (f discardFixture) failedPrepare(t *testing.T) postgres.RestartReceipt {
	t.Helper()
	return f.resign(t, f.prepared(t), func(r *agentwire.Receipt) { r.Code = "E-RUN-001" })
}

// resign changes a signed node report and signs it again with the node key.
func (f discardFixture) resign(t *testing.T, receipt postgres.RestartReceipt, change func(*agentwire.Receipt)) postgres.RestartReceipt {
	t.Helper()
	report, err := agentwire.DecodeCommittedReceipt(receipt.SigningBytes, receipt.Signature)
	if err != nil {
		t.Fatal(err)
	}
	change(report)
	raw, err := agentwire.SigningInput(report)
	if err != nil {
		t.Fatal(err)
	}
	receipt.SigningBytes, receipt.Signature = raw, ed25519.Sign(f.private, raw)
	return receipt
}

type discardCase struct {
	name     string
	step     func(*discardFixture)
	receipts func(discardFixture) []postgres.RestartReceipt
	history  []instanceEvent
	routes   func(*postgres.DiscardRouteRecord)
	allowed  bool
}

// The signer retires this operation's own candidate only from node receipts
// and its own route records.
func TestDiscardEvidenceRetiresOnlyThisOperationsUnroutedCandidate(t *testing.T) {
	base := newDiscardFixture(t)
	served, earlier := restartEvidenceID(0x17), restartEvidenceID(0x21)
	history := func(f discardFixture) []postgres.RestartReceipt {
		return []postgres.RestartReceipt{f.prepared(t), f.receipt(t, earlier, 0, 10, served, 0, false)}
	}
	candidate := retiredInstance{Revision: base.step.Revision}
	started := instanceEvent{Operation: earlier, Instance: candidate}
	retired := instanceEvent{Operation: restartEvidenceID(0x22), Instance: candidate, Retire: true, Verified: true}
	own := instanceEvent{Operation: work.ID(base.step.Lease.Key.OperationID), Instance: candidate}
	signed := func(backends ...runtime.RouteWorkBackend) func(*postgres.DiscardRouteRecord) {
		return func(r *postgres.DiscardRouteRecord) { r.Signed = [][]byte{base.route(t, backends...)} }
	}
	for _, tc := range []discardCase{
		{name: "this operation's unrouted candidate", allowed: true},
		{name: "S-1 another operation's instance", receipts: func(f discardFixture) []postgres.RestartReceipt {
			return []postgres.RestartReceipt{f.receipt(t, earlier, 4, 19, f.step.Revision, 0, false)}
		}},
		{name: "S-1 another ordinal", step: func(f *discardFixture) {
			f.step.RestartOrdinal, f.step.Input = 3, f.input(t, f.step.Revision, 3, true)
		}},
		{name: "S-1 digest mismatch", step: func(f *discardFixture) { f.step.ImageDigest = work.Digest{2} },
			receipts: func(discardFixture) []postgres.RestartReceipt { return history(base) }},
		{name: "S-1 no prepare receipt", receipts: func(discardFixture) []postgres.RestartReceipt { return nil }},
		{name: "S-1 tampered receipt", receipts: func(f discardFixture) []postgres.RestartReceipt {
			tampered := f.prepared(t)
			tampered.Signature[0] ^= 1
			return []postgres.RestartReceipt{tampered}
		}},
		{name: "S-1 not this operation's candidate", step: func(f *discardFixture) { f.step.Input = f.input(t, served, 0, true) }},
		{name: "S-1 prepare completed with a failure code", allowed: true, receipts: func(f discardFixture) []postgres.RestartReceipt {
			return []postgres.RestartReceipt{f.failedPrepare(t)}
		}},
		{name: "S-2 serving instance", history: []instanceEvent{started, own}},
		{name: "S-2 instance started under an earlier enrollment or long ago",
			history: append(append([]instanceEvent{started}, slices.Repeat([]instanceEvent{
				{Operation: earlier, Instance: retiredInstance{Revision: served}}}, 40)...), own)},
		{name: "S-2 the same instance retired since", allowed: true, history: []instanceEvent{started, retired, own}},
		{name: "S-2 retirement without a verified completion", history: []instanceEvent{
			started, {Operation: retired.Operation, Instance: candidate, Retire: true}, own}},
		{name: "S-2 started again after its retirement", history: []instanceEvent{started, retired,
			{Operation: restartEvidenceID(0x23), Instance: candidate}, own}},
		{name: "S-2 malformed record", history: []instanceEvent{{Operation: earlier, Malformed: true}, own}},
		{name: "S-2 another ordinal of the revision", allowed: true, history: []instanceEvent{
			{Operation: earlier, Instance: retiredInstance{Revision: base.step.Revision, Ordinal: 1}}, own}},
		{name: "S-3 bound route backend", routes: signed(base.backend(base.step.Revision, base.step.Target))},
		{name: "S-3 unbound backend on the host", routes: signed(base.backend(work.ID{}, work.ID{}))},
		{name: "S-3 malformed route record", routes: func(r *postgres.DiscardRouteRecord) { r.Signed = [][]byte{[]byte("not a route")} }},
		{name: "S-3 open route work", routes: func(r *postgres.DiscardRouteRecord) { r.Pending = true }},
		{name: "S-2 served route names the candidate", routes: func(r *postgres.DiscardRouteRecord) {
			r.Served = [][]byte{base.route(t, base.backend(base.step.Revision, base.step.Target))}
		}},
		{name: "S-2 served unbound route of an earlier instance", allowed: true, routes: func(r *postgres.DiscardRouteRecord) {
			r.Served = [][]byte{base.route(t, base.backend(work.ID{}, work.ID{}))}
		}},
		{name: "S-2 malformed served route", routes: func(r *postgres.DiscardRouteRecord) { r.Served = [][]byte{[]byte("bad")} }},
		{name: "S-5 fence order", receipts: func(f discardFixture) []postgres.RestartReceipt {
			return []postgres.RestartReceipt{f.receipt(t, work.ID(f.step.Lease.Key.OperationID), 4, 20, f.step.Revision, 0, false)}
		}},
		{name: "restart keeps its own drain rule", step: func(f *discardFixture) { f.step.Action = "planAppRestart" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := base
			if tc.step != nil {
				tc.step(&f)
			}
			receipts := history(f)
			if tc.receipts != nil {
				receipts = tc.receipts(f)
			}
			routes := postgres.DiscardRouteRecord{Server: f.server, Signed: [][]byte{f.route(t, f.backend(served, f.step.Target))}}
			if tc.routes != nil {
				tc.routes(&routes)
			}
			if got := f.decide(receipts, tc.history, routes); got != tc.allowed {
				t.Fatalf("정리 허용 %t, 기대 %t", got, tc.allowed)
			}
		})
	}
}

// S-4: a shift is refused once its candidate's retirement was signed.
func TestShiftIsRefusedAfterTheCandidateWasDiscarded(t *testing.T) {
	f := newDiscardFixture(t)
	candidate := retiredInstance{Revision: f.step.Revision}
	if discardedCandidate([][]byte{f.input(t, restartEvidenceID(0x17), 0, true)}, candidate) {
		t.Fatal("이전 인스턴스 은퇴가 전환을 막음")
	}
	if !discardedCandidate([][]byte{f.input(t, f.step.Revision, 0, true)}, candidate) {
		t.Fatal("정리한 후보의 전환이 허용됨")
	}
	if !discardedCandidate([][]byte{[]byte("bad")}, candidate) {
		t.Fatal("해석할 수 없는 은퇴 기록에서 전환이 허용됨")
	}
}

// A retirement counts only with the node's successful completion of exactly
// that signed record, verified with the keys of the generation that ran it.
func TestRetirementCompletedVerifiesTheNodeReceipt(t *testing.T) {
	f := newDiscardFixture(t)
	earlier := restartEvidenceID(0x22)
	receipt := f.receipt(t, earlier, 3, 12, f.step.Revision, 0, true)
	record := postgres.InstanceRecord{Operation: earlier, Agent: f.step.Agent, Step: 3, Retire: true, Fence: 12,
		Trust: uint64(f.step.Lease.Key.TrustGeneration), Enrollment: f.step.Enrollment, Receipt: receipt}
	keys := [][ed25519.PublicKeySize]byte{f.public}
	if !retirementCompleted(f.installation, f.step, keys, record) {
		t.Fatal("검증된 은퇴 완료를 인정하지 않음")
	}
	for name, change := range map[string]func(*postgres.InstanceRecord){
		"other fence":      func(r *postgres.InstanceRecord) { r.Fence = 13 },
		"other operation":  func(r *postgres.InstanceRecord) { r.Operation = restartEvidenceID(0x23) },
		"other step":       func(r *postgres.InstanceRecord) { r.Step = 4 },
		"a start":          func(r *postgres.InstanceRecord) { r.Retire = false },
		"other enrollment": func(r *postgres.InstanceRecord) { r.Enrollment++ },
		"tampered": func(r *postgres.InstanceRecord) {
			r.Receipt.Signature = slices.Clone(r.Receipt.Signature)
			r.Receipt.Signature[0] ^= 1
		},
		"no receipt": func(r *postgres.InstanceRecord) { r.Receipt.SigningBytes, r.Receipt.Signature = nil, nil },
	} {
		changed := record
		change(&changed)
		if retirementCompleted(f.installation, f.step, keys, changed) {
			t.Fatalf("%s: 검증되지 않은 은퇴를 인정함", name)
		}
	}
	if retirementCompleted(f.installation, f.step, nil, record) {
		t.Fatal("인증서 없는 세대의 은퇴를 인정함")
	}
}

// S-2 counts another operation's start of the candidate unless the node
// proved it never ran: a verified rejection, a verified completion with a
// failure code, or a journal that proved the intent was never accepted. A
// retry of the same deployment reuses the revision, so such a start must not
// block the retry's discard. A successful or unknown start still does.
func TestDiscardIgnoresStartsThatNeverRan(t *testing.T) {
	f := newDiscardFixture(t)
	earlier := restartEvidenceID(0x21)
	completed := f.receipt(t, earlier, 3, 12, f.step.Revision, 0, false)
	rejected := f.resign(t, completed, func(r *agentwire.Receipt) {
		r.ReceiptPhase, r.ObservedGeneration, r.ResourceIds, r.Code = agentwire.Rejected, 0, nil, "E-REQ-001"
	})
	failed := f.resign(t, completed, func(r *agentwire.Receipt) { r.Code = "E-RUN-001" })
	tampered := rejected
	tampered.Signature = slices.Clone(rejected.Signature)
	tampered.Signature[0] ^= 1
	unreported := postgres.RestartReceipt{Input: completed.Input}
	keys := [][ed25519.PublicKeySize]byte{f.public}
	own := instanceEvent{Operation: work.ID(f.step.Lease.Key.OperationID), Instance: retiredInstance{Revision: f.step.Revision}}
	for _, tc := range []struct {
		name       string
		receipt    postgres.RestartReceipt
		unaccepted bool
		keys       [][ed25519.PublicKeySize]byte
		fence      uint64
		allowed    bool
	}{
		{name: "rejected", receipt: rejected, keys: keys, allowed: true},
		{name: "never accepted", receipt: unreported, unaccepted: true, keys: keys, allowed: true},
		{name: "completed with a failure code", receipt: failed, keys: keys, allowed: true},
		{name: "completed", receipt: completed, keys: keys},
		{name: "accepted with no outcome", receipt: unreported, keys: keys},
		{name: "tampered rejection", receipt: tampered, keys: keys},
		{name: "rejection without certified keys", receipt: rejected},
		{name: "rejection of other work", receipt: rejected, keys: keys, fence: 13},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fence := uint64(12)
			if tc.fence != 0 {
				fence = tc.fence
			}
			record := postgres.InstanceRecord{Operation: earlier, Agent: f.step.Agent, Step: 3, Unaccepted: tc.unaccepted,
				Fence: fence, Trust: uint64(f.step.Lease.Key.TrustGeneration), Enrollment: f.step.Enrollment, Receipt: tc.receipt}
			event := instanceEventOf(f.installation, f.step, tc.keys, record)
			if event.Malformed || event.Instance != own.Instance {
				t.Fatalf("시작 기록 해석 오류: %+v", event)
			}
			routes := postgres.DiscardRouteRecord{Server: f.server}
			if got := f.decide([]postgres.RestartReceipt{f.prepared(t)}, []instanceEvent{event, own}, routes); got != tc.allowed {
				t.Fatalf("정리 허용 %t, 기대 %t", got, tc.allowed)
			}
		})
	}
}

// A revoked principal or an operation that never shifted stops every step
// except the retirement of the run's own failed candidate,
// which goes ahead on its original approval and the discard evidence.
func TestOnlyADiscardIsSignedWithoutCurrentAuthority(t *testing.T) {
	f := newDiscardFixture(t)
	discard := f.step
	drain := f.step
	drain.Input = f.input(t, restartEvidenceID(0x40), 0, true)
	prepare := f.step
	prepare.Stage, prepare.Input = postgres.StagePrepare, f.input(t, f.step.Revision, 0, false)
	restart := discard
	restart.Action = "planAppRestart"
	for _, tc := range []struct {
		name string
		step postgres.ManagedStepEvidence
		want bool
	}{
		{"discard", discard, true},
		{"drain of the previous instance", drain, false},
		{"prepare", prepare, false},
		{"restart retirement", restart, false},
	} {
		if got := stepSignable(tc.step); got != tc.want {
			t.Errorf("%s without current authority: signable %t, want %t", tc.name, got, tc.want)
		}
		tc.step.CurrentAuthority = true
		if !stepSignable(tc.step) {
			t.Errorf("%s with current authority must stay signable", tc.name)
		}
	}
}

// After a policy change the discard is still signed, with the generation of the
// node's session. A step with its current authority keeps the operation's
// generation, and the SQL holds every other step as policy-changed
// (failed-candidate follow-up ruling R-1).
func TestDiscardIsSignedWithTheSessionPolicy(t *testing.T) {
	f := newDiscardFixture(t)
	discard := f.step
	discard.Policy = 3
	for _, tc := range []struct {
		name    string
		session uint64
		current bool
		want    bool
	}{
		{"discard at the session generation", 3, false, true},
		{"discard at another generation", 4, false, false},
		{"discard at an earlier generation", 2, false, false},
		{"step with its current authority", 4, true, true},
	} {
		step := discard
		step.CurrentAuthority = tc.current
		if got := stepSignable(step) && sessionPolicy(step, postgres.AgentIdentityRow{Policy: tc.session}); got != tc.want {
			t.Errorf("%s: signable %t, want %t", tc.name, got, tc.want)
		}
	}
}

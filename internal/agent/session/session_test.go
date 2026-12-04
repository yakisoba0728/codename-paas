package session

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/workcodec"
)

const sessionID = "00000000-0000-4000-8000-000000000001"
const reportID = "00000000-0000-4000-8000-000000000002"

type memoryJournal struct {
	Journal
	regression, mismatch bool
	counter              uint64
	reports              []*workcodec.Receipt
	confirmed            bool
}

func (m *memoryJournal) Snapshot(context.Context) (workcodec.JournalHead, error) {
	return workcodec.JournalHead{Instance: sessionID, Counter: m.counter, Digest: make([]byte, 32), Previous: make([]byte, 32)}, nil
}
func (m *memoryJournal) Match(context.Context, *workcodec.HelloResult) error {
	if m.mismatch {
		return workcodec.ErrJournalDiverged
	}
	return nil
}
func (m *memoryJournal) Regression(context.Context, *workcodec.HelloResult) (*workcodec.HistoryRegression, error) {
	if m.regression {
		return &workcodec.HistoryRegression{}, nil
	}
	return nil, nil
}
func (m *memoryJournal) ConfirmCheckpoint(context.Context, *workcodec.HelloResult) error {
	m.confirmed = true
	return nil
}
func (m *memoryJournal) ConfirmAck(context.Context, *workcodec.ReceiptAck) error { return nil }
func (m *memoryJournal) Receipt(_ context.Context, counter uint64) (*workcodec.Receipt, error) {
	if counter == 0 || counter > uint64(len(m.reports)) {
		return nil, errors.New("missing report")
	}
	return m.reports[counter-1], nil
}

type pipe struct {
	recv  chan workcodec.Message
	out   chan workcodec.Message
	ctx   context.Context
	close context.CancelFunc
}

func (p *pipe) Open(ctx context.Context) agentwire.Stream {
	p.ctx, p.close = context.WithCancel(ctx)
	return p
}
func (p *pipe) Receive() (workcodec.Message, error) {
	select {
	case m := <-p.recv:
		return m, nil
	case <-p.ctx.Done():
		return nil, p.ctx.Err()
	}
}
func (p *pipe) Send(m workcodec.Message) error {
	select {
	case p.out <- m:
		return nil
	case <-p.ctx.Done():
		return p.ctx.Err()
	}
}
func (p *pipe) CloseRequest() error  { p.close(); return nil }
func (p *pipe) CloseResponse() error { p.close(); return nil }

type runner struct {
	applied chan struct{}
	receipt *workcodec.Receipt
}

func (r runner) Run(ctx context.Context, _ *workcodec.SignedEnvelope, _ *workcodec.Hello, _ *workcodec.HelloResult, _ string,
	current func(context.Context) (time.Time, error), publish func(*workcodec.Receipt) error) error {
	if _, err := current(ctx); err != nil {
		return err
	}
	r.applied <- struct{}{}
	return publish(r.receipt)
}

func fakeSession() (Session, *pipe, *memoryJournal, runner, chan *workcodec.Observation) {
	p := &pipe{recv: make(chan workcodec.Message, 8), out: make(chan workcodec.Message, 8)}
	report := &workcodec.Receipt{OperationId: reportID, Step: 1, Sequence: 1, WorkDigest: make([]byte, 32),
		ReceiptPhase: workcodec.Completed, ReportProof: &workcodec.ReportProof{JournalCounter: 1, ReportSequence: 1}}
	j := &memoryJournal{counter: 1, reports: []*workcodec.Receipt{report}}
	r := runner{applied: make(chan struct{}, 1), receipt: report}
	obs := make(chan *workcodec.Observation, 1)
	h := &workcodec.Hello{AgentId: sessionID, TrustGeneration: 1, EnrollmentGeneration: 1}
	return Session{Client: p, Journal: j, Executor: r, Reports: obs, Identity: h, KeyID: "node",
		Compatibility: workcodec.Compatibility{Version: "0.2.0", MinProtocol: 1, Protocol: 2, JournalSchema: 1, Capabilities: []string{"retire"}},
		Actions:       map[work.ActionKind]workcodec.ActionRequirement{work.ActionRetireTunnelConnector: {Version: "0.1.0", Capability: "retire"}},
		Sign:          func(context.Context, []byte) ([]byte, error) { return make([]byte, 64), nil },
		Verify:        func(context.Context, string, []byte, []byte) error { return nil },
	}, p, j, r, obs
}

func receiveTest[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case m := <-ch:
		return m
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for test frame")
	}
	var zero T
	return zero
}

func startTest(t *testing.T, s Session, p *pipe) (*workcodec.HelloResult, <-chan error, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	result := make(chan error, 1)
	go func() { result <- s.Run(ctx) }()
	hello := receiveTest(t, p.out).(*workcodec.Hello)
	now := time.Now()
	cp := &workcodec.HelloResult{AgentId: sessionID, SessionId: sessionID, SessionChallenge: make([]byte, 32), TrustGeneration: 1, EnrollmentGeneration: 1,
		ProtocolVersion: 1, ObservationMode: workcodec.Normal, ExpectedJournalDigest: make([]byte, 32), Capabilities: []string{"retire"}, ServerTime: workcodec.Timestamp(now),
		CheckpointProof: &workcodec.CheckpointProof{ClientNonce: hello.ClientNonce, KeyId: "work", Signature: make([]byte, 64), ExpiresAt: workcodec.Timestamp(now.Add(15 * time.Second))}}
	return cp, result, cancel
}

func TestSessionProofReplayAndExecution(t *testing.T) {
	s, p, j, r, observations := fakeSession()
	cp, result, cancel := startTest(t, s, p)
	p.recv <- cp
	proof := receiveTest(t, p.out).(*workcodec.JournalProof)
	if proof.ReportProof.AgentId != sessionID || proof.ReportProof.JournalCounter != 1 {
		t.Fatal("proof was detached from local head")
	}
	replayed := receiveTest(t, p.out).(*workcodec.Receipt)
	if !bytes.Equal(replayed.ReportProof.SessionChallenge, cp.SessionChallenge) {
		t.Fatal("receipt not rebound to session")
	}
	p.recv <- testAck(cp, replayed)
	h := receiveTest(t, p.out).(*workcodec.Heartbeat)
	p.recv <- testLease(cp, h)
	observations <- &workcodec.Observation{}
	observation := receiveTest(t, p.out).(*workcodec.Observation)
	if len(observation.GetReportProof().GetSignature()) != 64 {
		t.Fatal("observation was not signed")
	}
	close(observations)
	now := time.Now()
	input, err := workcodec.DecodeEnvelopeInput([]byte{0x52, 0})
	if err != nil {
		t.Fatal(err)
	}
	p.recv <- &workcodec.SignedEnvelope{Input: input, KeyId: "work", Signature: make([]byte, 64), IssuedAt: workcodec.Timestamp(now), ExpiresAt: workcodec.Timestamp(now.Add(30 * time.Second))}
	h = receiveTest(t, p.out).(*workcodec.Heartbeat)
	p.recv <- testLease(cp, h)
	receiveTest(t, r.applied)
	rp := receiveTest(t, p.out).(*workcodec.Receipt)
	p.recv <- testAck(cp, rp)
	cancel()
	if err := receiveTest(t, result); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if !j.confirmed {
		t.Fatal("checkpoint was not retained")
	}
}

func testAck(cp *workcodec.HelloResult, r *workcodec.Receipt) *workcodec.ReceiptAck {
	return &workcodec.ReceiptAck{AgentId: cp.AgentId, SessionId: cp.SessionId, SessionChallenge: cp.SessionChallenge,
		TrustGeneration: cp.TrustGeneration, EnrollmentGeneration: cp.EnrollmentGeneration, KeyId: "work", Signature: make([]byte, 64),
		CommittedReportSequence: r.ReportProof.ReportSequence, OperationId: r.OperationId, Step: r.Step, Sequence: r.Sequence,
		ReceiptPhase: r.ReceiptPhase, WorkDigest: r.WorkDigest}
}

func testLease(cp *workcodec.HelloResult, h *workcodec.Heartbeat) *workcodec.SessionLease {
	now := time.Now()
	return &workcodec.SessionLease{AgentId: cp.AgentId, SessionId: cp.SessionId, TrustGeneration: cp.TrustGeneration,
		EnrollmentGeneration: cp.EnrollmentGeneration, PolicyGeneration: cp.PolicyGeneration, Sequence: h.Sequence,
		IssuedAt: workcodec.Timestamp(now), ExpiresAt: workcodec.Timestamp(now.Add(30 * time.Second)),
		KeyId: "work", Signature: make([]byte, 64)}
}

func TestReplacementSignalsReadyOnlyWithAWorkLease(t *testing.T) {
	ready := errors.New("ready called")
	for _, tc := range []struct {
		name                    string
		observeOnly, downgraded bool
		want                    error
	}{
		{name: "observe-only checkpoint", observeOnly: true, want: ErrAuthority},
		{name: "downgraded while requesting lease", downgraded: true, want: ErrAuthority},
		{name: "authorized lease", want: ready},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, p, j, _, _ := fakeSession()
			j.counter = 0
			s.RequireWorkLease = true
			s.Verify = verifyTestRenewalSignature
			s.Ready = func(context.Context) error { return ready }
			cp, result, _ := startTest(t, s, p)
			if tc.observeOnly {
				cp.ObservationMode = workcodec.ObserveOnly
			}
			p.recv <- cp
			if _, ok := receiveTest(t, p.out).(*workcodec.JournalProof); !ok {
				t.Fatal("expected a journal proof")
			}
			if !tc.observeOnly {
				h := receiveTest(t, p.out).(*workcodec.Heartbeat)
				if tc.downgraded {
					p.recv <- &workcodec.ProtocolProblem{Code: "observe-only"}
				} else {
					confirmTestRenewal(t, p, cp, h)
				}
			}
			if err := receiveTest(t, result); !errors.Is(err, tc.want) {
				t.Fatalf("session returned %v, want %v", err, tc.want)
			}
		})
	}
}

func TestReplacementStopsIfLeaseExpiresDuringReadiness(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, p, j, _, reports := fakeSession()
		j.counter = 0
		s.RequireWorkLease = true
		s.Verify = verifyTestRenewalSignature
		s.Ready = func(context.Context) error {
			time.Sleep(31 * time.Second)
			return nil
		}
		cp, result, cancel := startTest(t, s, p)
		defer cancel()
		p.recv <- cp
		receiveTest(t, p.out)
		h := receiveTest(t, p.out).(*workcodec.Heartbeat)
		confirmTestRenewal(t, p, cp, h)
		reports <- &workcodec.Observation{}
		select {
		case out := <-p.out:
			t.Fatalf("replacement sent %T after its work lease expired", out)
		case err := <-result:
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("session returned %v, want the lease deadline error", err)
			}
		case <-time.After(32 * time.Second):
			t.Fatal("replacement did not stop after the lease expired")
		}
	})
}

func confirmTestRenewal(t *testing.T, p *pipe, cp *workcodec.HelloResult, first *workcodec.Heartbeat) {
	t.Helper()
	prepared := testLease(cp, first)
	prepared.Signature[0] = 1
	p.recv <- prepared
	confirm, ok := receiveTest(t, p.out).(*workcodec.Heartbeat)
	if !ok || confirm.Sequence != first.Sequence+1 || !bytes.Equal(confirm.RenewalLeaseSignature, prepared.Signature) {
		t.Fatal("candidate did not confirm receipt of the prepared lease")
	}
	p.recv <- testLease(cp, confirm)
}

func verifyTestRenewalSignature(_ context.Context, _ string, input, signature []byte) error {
	prepared := bytes.HasPrefix(input, []byte("codename.agent.v1/renewal-lease-prepare/1\x00"))
	if prepared != (signature[0] == 1) {
		return ErrAuthority
	}
	return nil
}

func TestCheckpointRejectsAuthorityAndReportsRegression(t *testing.T) {
	for _, test := range []struct {
		name                 string
		mutate               func(*workcodec.HelloResult)
		regression, mismatch bool
		want                 error
	}{
		{name: "invalid nonce", mutate: func(cp *workcodec.HelloResult) { cp.CheckpointProof.ClientNonce = nil }, want: ErrAuthority},
		{name: "expired proof", mutate: func(cp *workcodec.HelloResult) { cp.CheckpointProof.ExpiresAt = cp.ServerTime }, want: ErrAuthority},
		{name: "regression", regression: true, want: ErrDiverged},
		{name: "rollback", mismatch: true, want: context.Canceled},
	} {
		t.Run(test.name, func(t *testing.T) {
			s, p, j, _, observations := fakeSession()
			j.regression, j.mismatch = test.regression, test.mismatch
			cp, result, cancel := startTest(t, s, p)
			if test.mutate != nil {
				test.mutate(cp)
			}
			p.recv <- cp
			if test.regression || test.mismatch {
				verifyDivergenceTest(t, p, observations, test.regression, cancel)
			}
			if err := receiveTest(t, result); !errors.Is(err, test.want) {
				t.Fatalf("got %v, want %v", err, test.want)
			}
		})
	}
}

func verifyDivergenceTest(t *testing.T, p *pipe, observations chan<- *workcodec.Observation, regression bool, cancel func()) {
	t.Helper()
	proof := receiveTest(t, p.out).(*workcodec.JournalProof)
	if regression && len(proof.GetHistoryRegression().GetHelloSigningDigest()) != 32 {
		t.Fatal("missing history proof digest")
	}
	p.recv <- &workcodec.ProtocolProblem{Code: "journal-diverged"}
	if !regression {
		observations <- &workcodec.Observation{}
		receiveTest(t, p.out)
		cancel()
	}
}

func TestClockSkewAndEarlierDeadline(t *testing.T) {
	now := time.Now()
	for _, offset := range []time.Duration{-time.Minute, time.Minute, time.Minute + time.Millisecond} {
		a := establish(now.Add(offset), now, now)
		if a.safe != (offset.Abs() <= time.Minute) {
			t.Fatalf("unexpected skew decision: %v", offset)
		}
	}
	a := establish(now, now, now)
	issued := now.Add(-2 * time.Second)
	expires := issued.Add(45 * time.Second)
	if err := a.validWindow(issued, expires, now, now.Add(42*time.Second), time.Minute); !errors.Is(err, ErrAuthority) {
		t.Fatal("conservative issued deadline not enforced")
	}
	if a := establish(now, now, now.Add(9*time.Second)); a.safe {
		t.Fatal("excessive RTT accepted")
	}
	if err := a.validWork(new(workcodec.SignedEnvelope), now, now); !errors.Is(err, ErrAuthority) {
		t.Fatal(err)
	}
}

func TestDeferredFramesNeverBypassLease(t *testing.T) {
	s, p, j, r, _ := fakeSession()
	j.counter = 0
	cp, result, cancel := startTest(t, s, p)
	p.recv <- cp
	receiveTest(t, p.out)
	h := receiveTest(t, p.out).(*workcodec.Heartbeat)
	p.recv <- &workcodec.SignedEnvelope{}
	p.recv <- testAck(cp, r.receipt)
	p.recv <- testLease(cp, h)
	p.recv <- testAck(cp, r.receipt)
	bad := testAck(cp, r.receipt)
	bad.WorkDigest = []byte{1}
	p.recv <- bad
	if err := receiveTest(t, result); !errors.Is(err, ErrAuthority) {
		t.Fatal(err)
	}
	cancel()
	if len(r.applied) != 0 {
		t.Fatal("deferred invalid envelope reached runtime")
	}
}

func TestIncompatibleCheckpointRemainsObservationOnly(t *testing.T) {
	s, p, _, r, observations := fakeSession()
	cp, result, cancel := startTest(t, s, p)
	cp.ProtocolVersion, cp.ObservationMode = 0, workcodec.ObserveOnly
	p.recv <- cp
	receiveTest(t, p.out)
	p.recv <- &workcodec.ProtocolProblem{Code: "observe-only"}
	observations <- &workcodec.Observation{}
	if _, ok := receiveTest(t, p.out).(*workcodec.Observation); !ok {
		t.Fatal("incompatible session emitted writable frames")
	}
	p.recv <- &workcodec.SignedEnvelope{}
	cancel()
	if err := receiveTest(t, result); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if len(r.applied) != 0 {
		t.Fatal("observation-only session executed work")
	}
}

func TestInvalidLeaseCannotActivateWork(t *testing.T) {
	s, p, j, r, _ := fakeSession()
	j.counter = 0
	cp, result, _ := startTest(t, s, p)
	p.recv <- cp
	receiveTest(t, p.out)
	h := receiveTest(t, p.out).(*workcodec.Heartbeat)
	p.recv <- &workcodec.ReceiptAck{AgentId: "unexpected agent"}
	if err := receiveTest(t, result); !errors.Is(err, ErrAuthority) {
		t.Fatal(err)
	}
	l := &live{Session: s, cp: cp}
	lease := testLease(cp, h)
	lease.PolicyGeneration++
	if err := l.verifyLease(t.Context(), lease, h.Sequence, time.Now()); !errors.Is(err, ErrAuthority) {
		t.Fatal(err)
	}
	lease.PolicyGeneration--
	lease.Signature = nil
	if err := l.verifyLease(t.Context(), lease, h.Sequence, time.Now()); !errors.Is(err, ErrAuthority) {
		t.Fatal(err)
	}
	if err := l.renewIfWritable(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(r.applied) != 0 {
		t.Fatal("unleased work reached runtime")
	}
}

func TestRenewalKeepsPriorSessionWritableUntilReplacement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, p, j, _, _ := fakeSession()
		j.counter = 0
		next := make(chan Renewal, 1)
		s.Renewals = next
		cp, result, cancel := startTest(t, s, p)
		defer cancel()
		p.recv <- cp
		receiveTest(t, p.out)
		h := receiveTest(t, p.out).(*workcodec.Heartbeat)
		p.recv <- testLease(cp, h)
		installed := make(chan struct{}, 1)
		next <- Renewal{
			Request: &workcodec.CertificateRenewal{EnrollmentGeneration: 1, TrustGeneration: 1},
			Install: func(context.Context, *workcodec.CertificateResult) error { installed <- struct{}{}; return nil },
		}
		if _, ok := receiveTest(t, p.out).(*workcodec.CertificateRenewal); !ok {
			t.Fatal("renewal was not sent")
		}
		p.recv <- &workcodec.CertificateResult{EnrollmentGeneration: 1, TrustGeneration: 1,
			CertificateChainDer: [][]byte{{1}}, ExpiresAt: workcodec.Timestamp(time.Now().Add(time.Hour))}
		receiveTest(t, installed)
		time.Sleep(15 * time.Second)
		if _, ok := receiveTest(t, p.out).(*workcodec.Heartbeat); !ok {
			t.Fatal("previous session did not renew its work lease")
		}
		cancel()
		if err := receiveTest(t, result); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	})
	l := &live{}
	if err := l.renewCertificate(t.Context(), Renewal{}); !errors.Is(err, ErrAuthority) {
		t.Fatal(err)
	}
	if err := l.handleRenewal(t.Context(), Renewal{}, false); err != nil {
		t.Fatal(err)
	}
}

func TestExpiredLeaseStopsRuntimeWithStillValidEnvelope(t *testing.T) {
	s, _, _, r, _ := fakeSession()
	now := time.Now()
	hello := workcodec.Clone(s.Identity)
	s.Compatibility.Apply(hello)
	controls := &workcodec.HelloResult{Capabilities: hello.Capabilities}
	l := &live{Session: s, hello: hello, cp: controls, writable: true, time: establish(now, now, now), leaseUntil: now.Add(-time.Millisecond)}
	input, err := workcodec.DecodeEnvelopeInput([]byte{0x52, 0})
	if err != nil {
		t.Fatal(err)
	}
	envelope := &workcodec.SignedEnvelope{Input: input, IssuedAt: workcodec.Timestamp(now), ExpiresAt: workcodec.Timestamp(now.Add(time.Minute))}
	if err := l.execute(t.Context(), envelope); !errors.Is(err, ErrAuthority) {
		t.Fatalf("expired lease: %v", err)
	}
	if len(r.applied) != 0 {
		t.Fatal("executor applied work after its lease expired")
	}
}

package gateway

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/codename-dev/codename/internal/transport/agentwire"
)

func TestGatewayRenewalWaitsUntilItSendsTheFirstLease(t *testing.T) {
	for _, tc := range []handoffCase{
		{name: "lease denied"},
		{name: "lease delivery failed", grant: true, send: errors.New("stream closed")},
		{name: "candidate closed during delivery", grant: true, closed: true},
		{name: "candidate EOF during delivery", grant: true, eof: true},
		{name: "receipt replay before first heartbeat", grant: true, replay: true},
		{name: "lease delivered", grant: true},
		{name: "preparation expires without confirmation", grant: true, noConfirmation: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { testGatewayRenewalLeaseHandoff(t, tc) })
		})
	}
}

type handoffCase struct {
	name                                       string
	grant, closed, eof, replay, noConfirmation bool
	send                                       error
}

func testGatewayRenewalLeaseHandoff(t *testing.T, tc handoffCase) {
	t.Helper()
	previous := testPeer()
	candidate := previous
	cert := &x509.Certificate{Raw: []byte("renewed certificate"), NotAfter: previous.ExpiresAt}
	candidate.Fingerprint, candidate.Replaces = sha256.Sum256(cert.Raw), previous.Fingerprint
	checkpoint := &agentwire.HelloResult{
		SessionId: candidate.Identity.AgentId, ProtocolVersion: 1, EnrollmentGeneration: 1, TrustGeneration: 1,
		ObservationMode: agentwire.Normal,
		CheckpointProof: &agentwire.CheckpointProof{ExpiresAt: agentwire.Timestamp(time.Now().Add(2 * time.Minute))},
	}
	authority := &handoffAuthority{gatewayAuthority: gatewayAuthority{peer: candidate}, checkpoint: checkpoint}
	readEnd := make(chan struct{})
	finish := sync.OnceFunc(func() { close(readEnd) })
	inbox := &receiptInbox{}
	g := &Gateway{Authority: authority, Inbox: inbox, Relay: handoffRelay{onWork: finish}, Compatibility: agentwire.Compatibility{
		Version: "0.1.0", MinProtocol: 1, Protocol: 1, JournalSchema: 1,
	}}
	oldCtx, stop := context.WithCancel(t.Context())
	defer stop()
	old := &connection{ctx: oldCtx, cancel: stop, peer: previous}
	if err := g.promote(oldCtx, old, checkpoint.SessionId); err != nil {
		t.Fatal(err)
	}
	defer g.release(old)
	hello := testPeer().Identity
	hello.ProtocolVersion, hello.MinProtocolVersion, hello.JournalSchemaVersion = 1, 1, 1
	heartbeat := &agentwire.Heartbeat{
		SessionId: checkpoint.SessionId, Sequence: 1, TrustGeneration: 1, EnrollmentGeneration: 1,
	}
	frames := []agentwire.Message{hello, &agentwire.JournalProof{}}
	if tc.replay {
		authority.ack = &agentwire.ReceiptAck{}
		frames = append(frames, &agentwire.Receipt{
			AgentId: hello.AgentId, TargetId: hello.TargetId, EnrollmentGeneration: 1, TrustGeneration: 1,
			ReportProof: &agentwire.ReportProof{AgentId: hello.AgentId, SessionId: checkpoint.SessionId, ReportSequence: 1},
		})
	}
	wire := &handoffWire{fixtureWire: fixtureWire{in: append(frames, tc.heartbeats(heartbeat)...)}, readEnd: readEnd}
	candidateCtx, stopCandidate := context.WithCancel(t.Context())
	defer stopCandidate()
	wire.beforeSend = func(message agentwire.Message) error {
		if _, ok := message.(*agentwire.HelloResult); ok {
			return nil
		}
		if beforeRenewalConfirmation(message) && oldCtx.Err() != nil {
			t.Error("the previous stream closed before the preparation was confirmed")
		}
		switch message.(type) {
		case *agentwire.ProtocolProblem:
			finish()
		case *agentwire.SessionLease:
			if tc.closed {
				stopCandidate()
			}
			if tc.eof {
				finish()
				synctest.Wait()
			}
		}
		return tc.send
	}
	if tc.grant {
		authority.lease = &agentwire.SessionLease{
			Sequence: 1, ExpiresAt: agentwire.Timestamp(time.Now().Add(time.Minute)),
		}
	}
	transport := peerTransport{cert: cert, stopRead: func() error { finish(); return nil },
		response: http.NewResponseController(deadlineRecorder{httptest.NewRecorder()})}
	err := g.connect(context.WithValue(candidateCtx, peerKey{}, transport), wire)
	checkHandoffResult(t, tc, err, oldCtx.Err() != nil)
	if tc.replay && (inbox.calls != 1 || !authority.replayAdmitted) {
		t.Fatalf("renewal receipt replay reached inbox %d times, admitted %t", inbox.calls, authority.replayAdmitted)
	}
	if authority.confirmed {
		t.Error("the replacement checkpoint was confirmed separately from the first lease")
	}
}

func beforeRenewalConfirmation(message agentwire.Message) bool {
	lease, ok := message.(*agentwire.SessionLease)
	return !ok || lease.Sequence == 1
}

func (tc handoffCase) heartbeats(first *agentwire.Heartbeat) []agentwire.Message {
	if !tc.grant || tc.send != nil || tc.closed || tc.eof || tc.noConfirmation {
		return []agentwire.Message{first}
	}
	return []agentwire.Message{first, &agentwire.Heartbeat{
		SessionId: first.SessionId, Sequence: 2, TrustGeneration: first.TrustGeneration,
		EnrollmentGeneration: first.EnrollmentGeneration, RenewalLeaseSignature: []byte{1},
	}}
}

func checkHandoffResult(t *testing.T, tc handoffCase, err error, previousClosed bool) {
	t.Helper()
	if wantClosed := tc.grant && tc.send == nil && !tc.closed && !tc.eof && !tc.noConfirmation; previousClosed != wantClosed {
		t.Errorf("previous stream closed = %v, want %v", previousClosed, wantClosed)
	}
	if interrupted := tc.closed || tc.eof || tc.noConfirmation; (!interrupted && !errors.Is(err, tc.send)) || (interrupted && err == nil) {
		t.Errorf("connect returned %v, expected interruption %t or send result %v", err, interrupted, tc.send)
	}
}

type handoffAuthority struct {
	gatewayAuthority
	checkpoint     *agentwire.HelloResult
	lease          *agentwire.SessionLease
	confirmed      bool
	replayAdmitted bool
}

func (a *handoffAuthority) Checkpoint(context.Context, Peer, *agentwire.Hello, uint32, []string) (*agentwire.HelloResult, error) {
	return a.checkpoint, nil
}

func (a *handoffAuthority) Confirm(context.Context, Peer, *agentwire.HelloResult, *agentwire.JournalProof) (agentwire.ObservationMode, error) {
	a.confirmed = true
	return agentwire.Normal, nil
}

func (a *handoffAuthority) ConfirmRenewalReplay(context.Context, Peer, *agentwire.HelloResult, *agentwire.JournalProof) error {
	a.replayAdmitted = true
	return nil
}

func (a *handoffAuthority) Lease(context.Context, Peer, *agentwire.HelloResult, *agentwire.Heartbeat) (*agentwire.SessionLease, error) {
	return a.lease, nil
}

func (a *handoffAuthority) LeaseRenewal(_ context.Context, _ Peer, _ *agentwire.HelloResult,
	proof *agentwire.JournalProof, heartbeat *agentwire.Heartbeat, prepared *agentwire.SessionLease) (*agentwire.SessionLease, error) {
	if proof == nil {
		return nil, errors.New("missing replacement journal proof")
	}
	if prepared != nil {
		return &agentwire.SessionLease{Sequence: heartbeat.Sequence, ExpiresAt: prepared.ExpiresAt}, nil
	}
	return a.lease, nil
}

type handoffWire struct {
	fixtureWire
	beforeSend func(agentwire.Message) error
	readEnd    <-chan struct{}
}

func (w *handoffWire) Receive() (agentwire.Message, error) {
	if len(w.in) == 0 {
		<-w.readEnd
	}
	return w.fixtureWire.Receive()
}

func (w *handoffWire) Send(message agentwire.Message) error {
	return w.beforeSend(message)
}

type handoffRelay struct {
	Relay
	onWork func()
}

func (r handoffRelay) Work(context.Context, Scope) <-chan *agentwire.SignedEnvelope {
	r.onWork()
	return nil
}

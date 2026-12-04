package gateway

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/transport/agentwire"
)

func TestGatewayRenewalWaitsUntilItSendsTheFirstLease(t *testing.T) {
	for _, tc := range []struct {
		name   string
		grant  bool
		send   error
		closed bool
	}{
		{name: "lease denied"},
		{name: "lease delivery failed", grant: true, send: errors.New("stream closed")},
		{name: "candidate closed during delivery", grant: true, closed: true},
		{name: "lease delivered", grant: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testGatewayRenewalLeaseHandoff(t, tc.grant, tc.send, tc.closed)
		})
	}
}

func testGatewayRenewalLeaseHandoff(t *testing.T, grant bool, send error, closed bool) {
	t.Helper()
	previous := testPeer()
	candidate := previous
	cert := &x509.Certificate{Raw: []byte("renewed certificate"), NotAfter: previous.ExpiresAt}
	candidate.Fingerprint, candidate.Replaces = sha256.Sum256(cert.Raw), previous.Fingerprint
	checkpoint := &agentwire.HelloResult{
		SessionId: candidate.Identity.AgentId, ProtocolVersion: 1, EnrollmentGeneration: 1, TrustGeneration: 1,
		ObservationMode: agentwire.Normal,
	}
	authority := &handoffAuthority{gatewayAuthority: gatewayAuthority{peer: candidate}, checkpoint: checkpoint}
	g := &Gateway{Authority: authority, Relay: handoffRelay{}, Compatibility: agentwire.Compatibility{
		Version: "0.1.0", MinProtocol: 1, Protocol: 1, JournalSchema: 1,
	}}
	oldCtx, stop := context.WithCancel(t.Context())
	defer stop()
	old, err := g.reserve(oldCtx, previous, stop)
	if err != nil {
		t.Fatal(err)
	}
	defer g.release(old)
	hello := testPeer().Identity
	hello.ProtocolVersion, hello.MinProtocolVersion, hello.JournalSchemaVersion = 1, 1, 1
	heartbeat := &agentwire.Heartbeat{
		SessionId: checkpoint.SessionId, Sequence: 1, TrustGeneration: 1, EnrollmentGeneration: 1,
	}
	wire := &handoffWire{fixtureWire: fixtureWire{in: []agentwire.Message{hello, &agentwire.JournalProof{}, heartbeat}}}
	candidateCtx, stopCandidate := context.WithCancel(t.Context())
	defer stopCandidate()
	wire.beforeSend = func(message agentwire.Message) error {
		if _, ok := message.(*agentwire.HelloResult); ok {
			return nil
		}
		if oldCtx.Err() != nil {
			t.Error("the previous stream closed before the first lease was delivered")
		}
		if closed {
			stopCandidate()
		}
		return send
	}
	if grant {
		authority.lease = &agentwire.SessionLease{
			Sequence: 1, ExpiresAt: agentwire.Timestamp(time.Now().Add(time.Minute)),
		}
	}
	transport := peerTransport{cert: cert, stopRead: func() error { return nil },
		response: http.NewResponseController(deadlineRecorder{httptest.NewRecorder()})}
	if err := g.connect(context.WithValue(candidateCtx, peerKey{}, transport), wire); (!closed && !errors.Is(err, send)) || (closed && err == nil) {
		t.Fatalf("connect returned %v, want %v", err, send)
	}
	if authority.confirmed {
		t.Error("the replacement checkpoint was confirmed separately from the first lease")
	}
	if wantClosed := grant && send == nil && !closed; (oldCtx.Err() != nil) != wantClosed {
		t.Fatalf("previous stream closed = %v, want %v", oldCtx.Err() != nil, wantClosed)
	}
}

type handoffAuthority struct {
	gatewayAuthority
	checkpoint *agentwire.HelloResult
	lease      *agentwire.SessionLease
	confirmed  bool
}

func (a *handoffAuthority) Checkpoint(context.Context, Peer, *agentwire.Hello, uint32, []string) (*agentwire.HelloResult, error) {
	return a.checkpoint, nil
}

func (a *handoffAuthority) Confirm(context.Context, Peer, *agentwire.HelloResult, *agentwire.JournalProof) (agentwire.ObservationMode, error) {
	a.confirmed = true
	return agentwire.Normal, nil
}

func (a *handoffAuthority) Lease(context.Context, Peer, *agentwire.HelloResult, *agentwire.Heartbeat) (*agentwire.SessionLease, error) {
	return a.lease, nil
}

func (a *handoffAuthority) LeaseRenewal(_ context.Context, _ Peer, _ *agentwire.HelloResult,
	proof *agentwire.JournalProof, _ *agentwire.Heartbeat) (*agentwire.SessionLease, error) {
	if proof == nil {
		return nil, errors.New("missing replacement journal proof")
	}
	return a.lease, nil
}

type handoffWire struct {
	fixtureWire
	beforeSend func(agentwire.Message) error
}

func (w *handoffWire) Send(message agentwire.Message) error {
	return w.beforeSend(message)
}

type handoffRelay struct{ Relay }

func (handoffRelay) Work(context.Context, Scope) <-chan *agentwire.SignedEnvelope { return nil }

package gateway

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

// scriptedAuthority answers each signer call with the error its field
// returns; a nil field passes.
type scriptedAuthority struct {
	gatewayAuthority
	authenticate func() error
	checkpoint   func() error
	confirm      func() error
	lease        func() error
	check        func(context.Context) error
}

func (a *scriptedAuthority) Authenticate(ctx context.Context, cert *x509.Certificate) (Peer, error) {
	if a.authenticate != nil {
		if err := a.authenticate(); err != nil {
			return Peer{}, err
		}
	}
	peer := a.peer
	peer.Fingerprint = sha256.Sum256(cert.Raw)
	return peer, nil
}

func (a *scriptedAuthority) Check(ctx context.Context, _ Peer, _ string) error {
	if a.check != nil {
		return a.check(ctx)
	}
	return nil
}

func (a *scriptedAuthority) Checkpoint(context.Context, Peer, *agentwire.Hello, uint32, []string) (*agentwire.HelloResult, error) {
	if a.checkpoint != nil {
		if err := a.checkpoint(); err != nil {
			return nil, err
		}
	}
	return &agentwire.HelloResult{SessionId: "00000000-0000-4000-8000-000000000005"}, nil
}

func (a *scriptedAuthority) Confirm(context.Context, Peer, *agentwire.HelloResult, *agentwire.JournalProof) (agentwire.ObservationMode, error) {
	if a.confirm != nil {
		if err := a.confirm(); err != nil {
			return 0, err
		}
	}
	return agentwire.Normal, nil
}

func (a *scriptedAuthority) Lease(context.Context, Peer, *agentwire.HelloResult, *agentwire.Heartbeat) (*agentwire.SessionLease, error) {
	if a.lease != nil {
		if err := a.lease(); err != nil {
			return nil, err
		}
	}
	return nil, nil
}

func fails(err error) func() error { return func() error { return err } }

// R4 (final reverify, high 2): a node reconnects while the signer is still
// down. The gateway asks the authentication again within its deadline and
// then ends the stream as unavailable, so the node's backoff goes on; only a
// refusal the signer decided ends it as permission_denied, without a retry.
func TestAuthenticateTellsAnUndecidedCallFromARefusal(t *testing.T) {
	cert := &x509.Certificate{Raw: []byte("leaf"), NotAfter: time.Now().Add(time.Hour)}
	for _, c := range []struct {
		name   string
		err    error
		code   string
		reason string
		once   bool
	}{
		{"signer down", cpipc.ErrUnavailable, "unavailable", reasonAuthorityUnavailable, false},
		{"database failure", fmt.Errorf("%w: pq: connection reset", cpipc.ErrUnavailable), "unavailable", reasonAuthorityUnavailable, false},
		{"unplaced failure", errors.New("revoked"), "permission_denied", reasonAuthorityDenied, true},
		{"refused", cpipc.ErrDenied, "permission_denied", reasonAuthorityDenied, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var calls atomic.Int32
				authority := &scriptedAuthority{authenticate: func() error { calls.Add(1); return c.err }}
				_, err := (&Gateway{Authority: authority}).authenticate(t.Context(), cert)
				if agentwire.StreamEndCode(err) != c.code || endReason(err) != c.reason {
					t.Fatalf("authentication ended code=%s reason=%s, want %s/%s",
						agentwire.StreamEndCode(err), endReason(err), c.code, c.reason)
				}
				if once := calls.Load() == 1; once != c.once {
					t.Fatalf("authentication asked %d times", calls.Load())
				}
			})
		})
	}
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		authority := &scriptedAuthority{gatewayAuthority: gatewayAuthority{peer: testPeer()}, authenticate: func() error {
			if calls.Add(1) == 1 {
				return cpipc.ErrUnavailable
			}
			return nil
		}}
		if _, err := (&Gateway{Authority: authority}).authenticate(t.Context(), cert); err != nil {
			t.Fatalf("authentication that recovered within its deadline ended %v", err)
		}
	})
	expired := &x509.Certificate{Raw: []byte("leaf"), NotAfter: time.Now().Add(-time.Second)}
	authority := &scriptedAuthority{gatewayAuthority: gatewayAuthority{peer: testPeer()}}
	if _, err := (&Gateway{Authority: authority}).authenticate(t.Context(), expired); !agentwire.IsDenied(err) || endReason(err) != reasonCertExpired {
		t.Fatalf("an expired certificate authenticated: %v", err)
	}
}

// The handshake's checkpoint and confirmation, and a heartbeat's lease, end
// the session as unavailable when the signer call reached no decision, and as
// permission_denied only when the signer refused it (final reverify, medium).
func TestSignerCallsEndUndecidedSessionsAsUnavailable(t *testing.T) {
	peer := testPeer()
	for _, c := range []struct {
		err    error
		code   string
		reason string
	}{
		{cpipc.ErrUnavailable, "unavailable", reasonAuthorityUnavailable},
		{context.DeadlineExceeded, "unavailable", reasonAuthorityUnavailable},
		{cpipc.ErrDenied, "permission_denied", reasonAuthorityDenied},
	} {
		want := func(t *testing.T, step string, err error) {
			t.Helper()
			if agentwire.StreamEndCode(err) != c.code || endReason(err) != c.reason {
				t.Fatalf("%s failing with %v ended code=%s reason=%s", step, c.err, agentwire.StreamEndCode(err), endReason(err))
			}
		}
		g := &Gateway{Authority: &scriptedAuthority{checkpoint: fails(c.err)}}
		s, _ := testStream()
		_, err := g.handshake(t.Context(), s, peer, peer.Identity)
		want(t, "checkpoint", err)

		g = &Gateway{Authority: &scriptedAuthority{confirm: fails(c.err)}}
		s, _ = testStream(&agentwire.JournalProof{})
		handshake, err := g.handshake(t.Context(), s, peer, peer.Identity)
		want(t, "confirmation", err)
		if handshake.checkpoint == nil {
			t.Fatal("a failed confirmation left the checkpoint's session open")
		}

		cp := &agentwire.HelloResult{SessionId: "00000000-0000-4000-8000-000000000005", TrustGeneration: 1, EnrollmentGeneration: 1}
		l := live{peer: peer, hello: peer.Identity, checkpoint: cp, mode: agentwire.Normal}
		g = &Gateway{Authority: &scriptedAuthority{lease: fails(c.err)}}
		s, _ = testStream()
		var last uint64
		err = g.lease(t.Context(), s, l, &agentwire.Heartbeat{SessionId: cp.SessionId, Sequence: 1, TrustGeneration: 1, EnrollmentGeneration: 1}, &last)
		want(t, "lease", err)
	}
}

// writeDeadlines records the last write deadline the gateway set.
type writeDeadlines struct {
	*httptest.ResponseRecorder
	last *time.Time
}

func (w writeDeadlines) SetWriteDeadline(deadline time.Time) error {
	if !deadline.IsZero() {
		*w.last = deadline
	}
	return nil
}

func (writeDeadlines) SetReadDeadline(time.Time) error { return nil }

// R4 (final reverify, high 1 and medium): a receipt whose session check
// takes its whole timeout, whose insert does too, whose ack comes at the end
// of its wait and whose check after the ack keeps failing without a decision
// ends the session as unavailable early enough that, with the session close,
// the node hears it within agentwire.ReceiptAnswerBound, before its own wait
// runs out. An ack that does come is written by the same deadline.
func TestReceiptAnswerReachesTheNodeWithinItsWait(t *testing.T) {
	if 2*checkTimeout+agentwire.ReceiptAckWait > frameBound(&agentwire.Receipt{}) ||
		frameBound(&agentwire.Receipt{})+closeTimeout > agentwire.ReceiptAnswerBound ||
		frameBound(&agentwire.Heartbeat{})+closeTimeout > agentwire.FrameAnswerBound ||
		agentwire.ReceiptAnswerBound >= agentwire.ReceiptAnswerWait || agentwire.FrameAnswerBound >= agentwire.FrameAnswerWait {
		t.Fatal("the gateway's frame bounds do not fit the node's waits")
	}
	peer := testPeer()
	cp := &agentwire.HelloResult{SessionId: "00000000-0000-4000-8000-000000000005"}
	l := live{peer: peer, hello: peer.Identity, checkpoint: cp}
	synctest.Test(t, func(t *testing.T) {
		var acked atomic.Bool
		authority := &scriptedAuthority{check: func(ctx context.Context) error {
			if acked.Load() {
				return cpipc.ErrUnavailable
			}
			time.Sleep(checkTimeout - time.Millisecond)
			return nil
		}}
		authority.await = func(ctx context.Context) (*agentwire.ReceiptAck, error) {
			<-ctx.Done()
			acked.Store(true)
			return &agentwire.ReceiptAck{}, nil
		}
		g := &Gateway{Authority: authority, Inbox: slowInbox{}}
		s, wire := testStream()
		started := time.Now()
		var sequence uint64
		err := g.handle(t.Context(), s, l, receiptFixture(peer, cp.SessionId), &sequence)
		answered := time.Since(started) + closeTimeout
		if !agentwire.IsUnavailable(err) || len(wire.out) != 0 {
			t.Fatalf("receipt ended code=%s with %d frames sent", agentwire.StreamEndCode(err), len(wire.out))
		}
		if answered > agentwire.ReceiptAnswerBound {
			t.Fatalf("node hears the end %v after its receipt, past the gateway's bound %v", answered, agentwire.ReceiptAnswerBound)
		}
	})
	synctest.Test(t, func(t *testing.T) {
		authority := &scriptedAuthority{}
		authority.await = func(context.Context) (*agentwire.ReceiptAck, error) {
			time.Sleep(frameBound(&agentwire.Receipt{}) - 2*time.Second)
			return &agentwire.ReceiptAck{}, nil
		}
		g := &Gateway{Authority: authority, Inbox: &receiptInbox{}}
		var written time.Time
		s, wire := testStream()
		s.transport.response = http.NewResponseController(writeDeadlines{httptest.NewRecorder(), &written})
		started := time.Now()
		var sequence uint64
		if err := g.handle(t.Context(), s, l, receiptFixture(peer, cp.SessionId), &sequence); err != nil || len(wire.out) != 1 {
			t.Fatalf("late ack was not relayed: %v", err)
		}
		if limit := started.Add(frameBound(&agentwire.Receipt{})); written.After(limit) {
			t.Fatalf("ack write may end %v after the receipt, past the frame bound %v",
				written.Sub(started), frameBound(&agentwire.Receipt{}))
		}
	})
}

type slowInbox struct{}

func (slowInbox) Insert(ctx context.Context, _ Scope, _ []byte) error {
	time.Sleep(checkTimeout - time.Millisecond)
	return ctx.Err()
}

// The session check retried past the certificate's expiry: the quarantine
// lookup fails without a decision until the certificate expired, then passes.
// The check refuses as cert-expired instead of passing, so the gateway sends
// no ack after the expiry (final reverify, medium).
func TestCheckRefusesACertificateThatExpiredDuringRetries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		peer := testPeer()
		peer.ExpiresAt = time.Now().Add(time.Second)
		quarantine := &flakyQuarantine{until: peer.ExpiresAt.Add(time.Second)}
		g := &Gateway{Authority: &scriptedAuthority{}, Quarantine: quarantine}
		err := g.check(t.Context(), peer, "")
		if !agentwire.IsDenied(err) || endReason(err) != reasonCertExpired {
			t.Fatalf("check across the expiry ended code=%s reason=%s", agentwire.StreamEndCode(err), endReason(err))
		}
	})
}

type flakyQuarantine struct {
	ports.IdentityQuarantineIngress
	until time.Time
}

func (q *flakyQuarantine) ActiveQuarantine(context.Context, ports.IdentityQuarantineRef) (ports.IdentityQuarantine, bool, error) {
	if time.Now().Before(q.until) {
		return ports.IdentityQuarantine{}, false, errors.New("pq: connection reset")
	}
	return ports.IdentityQuarantine{}, false, nil
}

// A frame in flight when the periodic check canceled the session ends it with
// that check's end, not the cancellation it caused: a quarantine found while
// a receipt waits for its ack stays a refusal, and a check that reached no
// decision stays unavailable (final reverify, medium). A refusal the frame
// reached itself stands.
func TestFrameInFlightKeepsTheCheckEnd(t *testing.T) {
	for _, c := range []struct {
		name  string
		cause error
		frame error
		want  string
	}{
		{"quarantine during ack wait", ended(reasonQuarantineActive, agentwire.Denied()),
			ended(reasonAckUnavailable, agentwire.Unavailable()), reasonQuarantineActive},
		{"undecided check before a frame check", ended(reasonAuthorityUnavailable, agentwire.Unavailable()),
			context.Canceled, reasonAuthorityUnavailable},
		{"frame refused", ended(reasonAuthorityUnavailable, agentwire.Unavailable()),
			ended(reasonCertExpired, agentwire.Denied()), reasonCertExpired},
	} {
		ctx, cancel := context.WithCancel(t.Context())
		conn := &connection{ctx: ctx, cancel: cancel}
		conn.failure.record(c.cause)
		cancel()
		if got := endReason(settle(ctx, conn, c.frame)); got != c.want {
			t.Errorf("%s: session ended with reason %s, want %s", c.name, got, c.want)
		}
	}
}

// The agent leaving its stream is a normal stop: the relay ends without the
// refusal it logs as ended by the gateway. A newer session of the same agent
// ends the old one with a labelled reason (final reverify, low).
func TestRelayEndLabelsNormalStops(t *testing.T) {
	request, leave := context.WithCancel(t.Context())
	leave()
	conn := &connection{request: request}
	if err := relayEnd(make(chan struct{}), conn); err != nil {
		t.Fatalf("an agent that left ended as %s", agentwire.StreamEndCode(err))
	}
	g := &Gateway{Authority: &gatewayAuthority{}}
	old := &connection{ctx: t.Context(), cancel: func() {}, peer: testPeer(), request: t.Context()}
	if err := g.promote(t.Context(), old, "s"); err != nil {
		t.Fatal(err)
	}
	if err := g.promote(t.Context(), &connection{ctx: t.Context(), cancel: func() {}, peer: testPeer()}, "s"); err != nil {
		t.Fatal(err)
	}
	if err := relayEnd(make(chan struct{}), old); endReason(err) != reasonSuperseded || !agentwire.IsDenied(err) {
		t.Fatalf("a superseded session ended %s reason=%s", agentwire.StreamEndCode(err), endReason(err))
	}
}

// A frame whose bound ran out before its session check reached a decision
// ends the session as unavailable, not with the deadline's own code, which
// the node reads as final.
func TestCheckAfterTheFrameBoundIsUnavailable(t *testing.T) {
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	g := &Gateway{Authority: &scriptedAuthority{}}
	if err := g.check(ctx, testPeer(), ""); !agentwire.IsUnavailable(err) || endReason(err) != reasonAuthorityUnavailable {
		t.Fatalf("check past the frame bound ended code=%s reason=%s", agentwire.StreamEndCode(err), endReason(err))
	}
}

// leavingWire hands over its frames and then blocks like an open stream until
// the agent leaves, when the read fails as a reset stream does.
type leavingWire struct {
	fixtureWire
	left   chan struct{}
	onSend func(agentwire.Message)
}

func (w *leavingWire) Receive() (agentwire.Message, error) {
	if len(w.in) != 0 {
		return w.fixtureWire.Receive()
	}
	<-w.left
	return nil, errors.New("stream reset by the agent")
}

func (w *leavingWire) Send(message agentwire.Message) error {
	if w.onSend != nil {
		w.onSend(message)
	}
	return w.fixtureWire.Send(message)
}

// Low (VM rerun at 508c2ec1): an agent that stops leaves its stream, and the
// gateway logged that normal stop as "agent session ended by the gateway ...
// code=permission_denied". Once the agent's request has ended, the relay ends
// without an error and logs no session end.
func TestAgentStopLogsNoRefusal(t *testing.T) {
	logs := captureWarnings(t)
	peer := testPeer()
	cert := &x509.Certificate{Raw: []byte("leaf"), NotAfter: peer.ExpiresAt}
	peer.Fingerprint = sha256.Sum256(cert.Raw)
	request, leave := context.WithCancel(t.Context())
	defer leave()
	wire := &leavingWire{fixtureWire: fixtureWire{in: []agentwire.Message{peer.Identity, &agentwire.JournalProof{}}}, left: make(chan struct{})}
	var once sync.Once
	stop := func() { once.Do(func() { close(wire.left) }) }
	wire.onSend = func(message agentwire.Message) {
		if _, ok := message.(*agentwire.ProtocolProblem); ok {
			leave()
			stop()
		}
	}
	transport := peerTransport{cert: cert, stopRead: func() error { stop(); return nil },
		response: http.NewResponseController(deadlineRecorder{httptest.NewRecorder()})}
	g := &Gateway{Authority: &scriptedAuthority{gatewayAuthority: gatewayAuthority{peer: peer}}}
	if err := g.connect(context.WithValue(request, peerKey{}, transport), wire); err != nil {
		t.Fatalf("an agent that stopped ended code=%s reason=%s", agentwire.StreamEndCode(err), endReason(err))
	}
	if strings.Contains(logs.String(), "agent session ended by the gateway") {
		t.Fatalf("a normal stop logged a session end: %q", logs.String())
	}
}

// Low (stop order): when the agent leaves, the stream's read error can reach
// the relay before the agent's request ends. That is still a normal stop:
// the relay waits briefly for the request to end and logs no "stage=read"
// session end.
func TestAgentStopLogsNoReadEndWhenTheReadFailsFirst(t *testing.T) {
	logs := captureWarnings(t)
	peer := testPeer()
	cert := &x509.Certificate{Raw: []byte("leaf"), NotAfter: peer.ExpiresAt}
	peer.Fingerprint = sha256.Sum256(cert.Raw)
	request, leave := context.WithCancel(t.Context())
	defer leave()
	wire := &leavingWire{fixtureWire: fixtureWire{in: []agentwire.Message{peer.Identity, &agentwire.JournalProof{}}}, left: make(chan struct{})}
	var once sync.Once
	stop := func() { once.Do(func() { close(wire.left) }) }
	wire.onSend = func(message agentwire.Message) {
		if _, ok := message.(*agentwire.ProtocolProblem); ok {
			// The read fails now; the request ends only afterwards.
			stop()
			time.AfterFunc(100*time.Millisecond, leave)
		}
	}
	transport := peerTransport{cert: cert, stopRead: func() error { stop(); return nil },
		response: http.NewResponseController(deadlineRecorder{httptest.NewRecorder()})}
	g := &Gateway{Authority: &scriptedAuthority{gatewayAuthority: gatewayAuthority{peer: peer}}}
	if err := g.connect(context.WithValue(request, peerKey{}, transport), wire); err != nil {
		t.Fatalf("an agent that stopped ended code=%s reason=%s", agentwire.StreamEndCode(err), endReason(err))
	}
	if strings.Contains(logs.String(), "agent session ended by the gateway") {
		t.Fatalf("a normal stop logged a session end: %q", logs.String())
	}
}

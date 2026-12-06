package gateway

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

type fixtureWire struct {
	in, out []agentwire.Message
}

func (w *fixtureWire) Receive() (agentwire.Message, error) {
	if len(w.in) == 0 {
		return nil, io.EOF
	}
	frame := w.in[0]
	w.in = w.in[1:]
	return frame, nil
}

func (w *fixtureWire) Send(message agentwire.Message) error {
	w.out = append(w.out, message)
	return nil
}

type deadlineRecorder struct{ *httptest.ResponseRecorder }

func (deadlineRecorder) SetReadDeadline(time.Time) error  { return nil }
func (deadlineRecorder) SetWriteDeadline(time.Time) error { return nil }

func testStream(messages ...agentwire.Message) (stream, *fixtureWire) {
	w := &fixtureWire{in: messages}
	return stream{AgentReceiver: w, transport: peerTransport{
		response: http.NewResponseController(deadlineRecorder{httptest.NewRecorder()}),
	}}, w
}

type gatewayAuthority struct {
	Authority
	peer Peer
	err  error
	ack  *agentwire.ReceiptAck
	// await replaces the ack wait when set.
	await func(context.Context) (*agentwire.ReceiptAck, error)
	// checked, when set, sees the context of every session check.
	checked func(context.Context)
}

func (a *gatewayAuthority) Authenticate(context.Context, *x509.Certificate) (Peer, error) {
	return a.peer, nil
}

func (a *gatewayAuthority) Check(ctx context.Context, _ Peer, _ string) error {
	if a.checked != nil {
		a.checked(ctx)
	}
	return a.err
}

func (a *gatewayAuthority) CheckActiveSession(context.Context, Peer, string) error {
	return a.err
}

func (a *gatewayAuthority) CloseSession(context.Context, Peer, string) error { return nil }

func (a *gatewayAuthority) AwaitAck(ctx context.Context, _ Peer, _ Scope, _ uint64) (*agentwire.ReceiptAck, error) {
	if a.await != nil {
		return a.await(ctx)
	}
	return a.ack, nil
}

func testPeer() Peer {
	return Peer{Identity: &agentwire.Hello{
		InstallationId:  "00000000-0000-4000-8000-000000000001",
		OrgId:           "00000000-0000-4000-8000-000000000002",
		AgentId:         "00000000-0000-4000-8000-000000000003",
		TargetId:        "00000000-0000-4000-8000-000000000004",
		JournalInstance: "local", ClientNonce: make([]byte, 32), JournalDigest: make([]byte, 32),
		AgentVersion: "0.1.0", EnrollmentGeneration: 1, TrustGeneration: 1,
	}, Fingerprint: ports.Digest{1}, ExpiresAt: time.Now().Add(time.Hour)}
}

func TestHelloMustMatchAuthenticatedIdentity(t *testing.T) {
	peer := testPeer()
	other := testPeer()
	other.Identity.AgentId = other.Identity.TargetId
	s, _ := testStream(other.Identity)
	if _, err := readHello(s, peer); err == nil {
		t.Fatal("hello for a different node passed peer binding")
	}
	s, _ = testStream(peer.Identity)
	if _, err := readHello(s, peer); err != nil {
		t.Fatal(err)
	}
}

type receiptInbox struct {
	calls int
	left  time.Duration
}

func (i *receiptInbox) Insert(ctx context.Context, _ Scope, _ []byte) error {
	i.calls++
	if deadline, ok := ctx.Deadline(); ok {
		i.left = time.Until(deadline)
	}
	return nil
}

// TestReceiptAckWaitsAsLongAsTheNode: the gateway bounds the inbox insert by
// its check timeout, but waits for the worker to commit the receipt as long
// as the node waits for the ack (agentwire.ReceiptAckWait), so a slow commit
// does not end the node's session before the node would.
// The receipt frame reaches the ack wait through handle(), as the stream
// delivers it, with the node's ReceiptAckWait left: other frames keep
// 2*checkTimeout, which would cut an ack committed after 10 s.
func TestReceiptAckWaitsAsLongAsTheNode(t *testing.T) {
	peer := testPeer()
	cp := &agentwire.HelloResult{SessionId: "00000000-0000-4000-8000-000000000005"}
	l := live{peer: peer, hello: peer.Identity, checkpoint: cp}
	inbox := &receiptInbox{}
	ack := &agentwire.ReceiptAck{}
	var left time.Duration
	authority := &gatewayAuthority{await: func(ctx context.Context) (*agentwire.ReceiptAck, error) {
		deadline, ok := ctx.Deadline()
		if !ok {
			return nil, errors.New("unbounded ack wait")
		}
		left = time.Until(deadline)
		return ack, nil
	}}
	g := &Gateway{Authority: authority, Inbox: inbox}
	s, wire := testStream()
	r := &agentwire.Receipt{
		AgentId: peer.Identity.AgentId, TargetId: peer.Identity.TargetId, EnrollmentGeneration: 1, TrustGeneration: 1,
		ReportProof: &agentwire.ReportProof{AgentId: peer.Identity.AgentId, SessionId: cp.SessionId},
	}
	var sequence uint64
	if err := g.handle(t.Context(), s, l, r, &sequence); err != nil || len(wire.out) != 1 || wire.out[0] != ack {
		t.Fatalf("receipt ack was not relayed: %v", err)
	}
	if inbox.left > checkTimeout || left <= 2*checkTimeout || left < agentwire.ReceiptAckWait-time.Second || left > agentwire.ReceiptAckWait {
		t.Fatalf("receipt waits: insert %v, ack %v; want the check timeout and the node's %v", inbox.left, left, agentwire.ReceiptAckWait)
	}
	if frameBound(&agentwire.Heartbeat{}) != 2*checkTimeout {
		t.Fatal("frames other than receipts lost their bound")
	}
	// An ack that does not come in that time still ends the session; the
	// node sends the receipt again on the next one.
	authority.await = func(context.Context) (*agentwire.ReceiptAck, error) { return nil, context.DeadlineExceeded }
	if err := g.handle(t.Context(), s, l, r, &sequence); err == nil || len(wire.out) != 1 {
		t.Fatalf("a receipt without an ack was answered: %v", err)
	}
}

// R1: a worker commit that takes nearly the node's whole wait, longer than the
// other frames' bound, still gets its ack relayed, and the session check after
// the ack still has its own check timeout.
func TestReceiptAckCommittedAfterTenSeconds(t *testing.T) {
	peer := testPeer()
	cp := &agentwire.HelloResult{SessionId: "00000000-0000-4000-8000-000000000005"}
	l := live{peer: peer, hello: peer.Identity, checkpoint: cp}
	ack := &agentwire.ReceiptAck{}
	commit := agentwire.ReceiptAckWait - 500*time.Millisecond
	acked := false
	authority := &gatewayAuthority{await: func(ctx context.Context) (*agentwire.ReceiptAck, error) {
		select {
		case <-time.After(commit):
			acked = true
			return ack, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}}
	var checkLeft time.Duration
	authority.checked = func(ctx context.Context) {
		if deadline, ok := ctx.Deadline(); ok && acked {
			checkLeft = time.Until(deadline)
		}
	}
	g := &Gateway{Authority: authority, Inbox: &receiptInbox{}}
	s, wire := testStream()
	r := &agentwire.Receipt{
		AgentId: peer.Identity.AgentId, TargetId: peer.Identity.TargetId, EnrollmentGeneration: 1, TrustGeneration: 1,
		ReportProof: &agentwire.ReportProof{AgentId: peer.Identity.AgentId, SessionId: cp.SessionId},
	}
	var sequence uint64
	if err := g.handle(t.Context(), s, l, r, &sequence); err != nil || len(wire.out) != 1 || wire.out[0] != ack {
		t.Fatalf("an ack committed after %v was not relayed: %v", commit, err)
	}
	if commit <= 2*checkTimeout || checkLeft < checkTimeout-time.Second {
		t.Fatalf("the session check after an ack committed at %v had %v; want the check timeout %v", commit, checkLeft, checkTimeout)
	}
}

func TestReceiptAgentMustMatchAuthenticatedIdentity(t *testing.T) {
	peer := testPeer()
	cp := &agentwire.HelloResult{SessionId: "00000000-0000-4000-8000-000000000005"}
	l := live{peer: peer, hello: peer.Identity, checkpoint: cp}
	inbox := &receiptInbox{}
	ack := &agentwire.ReceiptAck{}
	g := &Gateway{Authority: &gatewayAuthority{ack: ack}, Inbox: inbox}
	s, wire := testStream()
	r := &agentwire.Receipt{
		AgentId: peer.Identity.TargetId, TargetId: peer.Identity.TargetId, EnrollmentGeneration: 1, TrustGeneration: 1,
		ReportProof: &agentwire.ReportProof{AgentId: peer.Identity.AgentId, SessionId: cp.SessionId},
	}
	if err := g.receipt(t.Context(), s, l, r); err == nil || inbox.calls != 0 {
		t.Fatalf("receipt outside session identity reached inbox: count=%d error=%v", inbox.calls, err)
	}
	r.AgentId = peer.Identity.AgentId
	if err := g.receipt(t.Context(), s, l, r); err != nil || inbox.calls != 1 || len(wire.out) != 1 || wire.out[0] != ack {
		t.Fatalf("receipt was not relayed with its acknowledgment: count=%d error=%v", inbox.calls, err)
	}
}

func TestDispatchRechecksAuthorityImmediatelyBeforeSending(t *testing.T) {
	peer := testPeer()
	// The signer refuses a certificate that is no longer active.
	a := &gatewayAuthority{err: cpipc.ErrDenied}
	g := &Gateway{Authority: a, Actions: map[work.ActionKind]agentwire.ActionRequirement{
		work.ActionEnsureRevision: {Version: "0.1.0"},
	}}
	l := live{peer: peer, hello: peer.Identity, checkpoint: &agentwire.HelloResult{ProtocolVersion: 1}}
	s, wire := testStream()
	id := work.ID{6: 0x40, 8: 0x80, 15: 1}
	input, _, err := agentwire.PrepareDockerRevision(agentwire.DockerRevisionInput{
		Application: id, Service: id, Revision: id, Placement: id,
		Repository: "docker.io/library/test", ImageDigest: work.Digest{1}, Port: 8080,
	})
	if err != nil {
		t.Fatal(err)
	}
	body, err := (agentwire.SignerEnvelope{Input: input}).EncodeSigned([32]byte{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	env := new(agentwire.SignedEnvelope)
	if err := agentwire.Decode(body, env); err != nil {
		t.Fatal(err)
	}
	if err := g.dispatch(t.Context(), s, l, env); err == nil || len(wire.out) != 0 {
		t.Fatalf("dispatch after authority change: sent=%d error=%v", len(wire.out), err)
	}
	a.err = nil
	if err := g.dispatch(t.Context(), s, l, env); err != nil || len(wire.out) != 1 {
		t.Fatalf("dispatch with active authority: sent=%d error=%v", len(wire.out), err)
	}
}

type fakeLogs struct{ calls int }

func (f *fakeLogs) OpenLogs(context.Context, Peer, *agentwire.DataStreamHello) (LogCommit, error) {
	return func(_ context.Context, frame agentwire.Message) (*agentwire.LogAck, error) {
		f.calls++
		if _, ok := frame.(*agentwire.LogBatch); !ok {
			return nil, errors.New("missing verified log proof")
		}
		return &agentwire.LogAck{Cursor: &agentwire.SpoolCursor{NextOffset: 1}}, nil
	}, nil
}

func TestLogsAcknowledgeOnlyCommittedFrames(t *testing.T) {
	peer := testPeer()
	cert := &x509.Certificate{Raw: []byte("test cert"), NotAfter: peer.ExpiresAt}
	peer.Fingerprint = sha256.Sum256(cert.Raw)
	logs := &fakeLogs{}
	g := &Gateway{Authority: &gatewayAuthority{peer: peer}, Logs: logs}
	hello := &agentwire.DataStreamHello{SessionId: peer.Identity.AgentId, Cursor: &agentwire.SpoolCursor{}, Grant: []byte{1}}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	conn := &connection{ctx: ctx, cancel: cancel, peer: peer}
	if err := g.promote(ctx, conn, hello.SessionId); err != nil {
		t.Fatal(err)
	}
	defer g.release(conn)
	g.bindLogSession(conn, hello.SessionId)
	for _, tc := range []struct {
		name  string
		frame agentwire.Message
		allow bool
	}{
		{"committed batch", &agentwire.LogBatch{}, true},
		{"uncommitted gap", &agentwire.LogGap{}, false},
		{"unexpected frame", &agentwire.Heartbeat{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, wire := testStream(hello, tc.frame)
			s.transport.cert = cert
			ctx := context.WithValue(t.Context(), peerKey{}, s.transport)
			err := g.openLogs(ctx, wire)
			if tc.allow != (err == nil && len(wire.out) == 1) || !tc.allow && (err == nil || len(wire.out) != 0) {
				t.Fatalf("log relay sent %d acknowledgments, err=%v", len(wire.out), err)
			}
		})
	}
	if logs.calls != 2 {
		t.Fatalf("unexpected log commit count: %d", logs.calls)
	}
}

func TestConnectClosesSessionAfterConfirmationIsInterrupted(t *testing.T) {
	for _, test := range []struct {
		name    string
		failure error
	}{
		{"confirmation response lost", io.ErrUnexpectedEOF},
		{"connection cancelled after confirmation", nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			peer := testPeer()
			certificate := &x509.Certificate{Raw: []byte("current certificate"), NotAfter: peer.ExpiresAt}
			peer.Fingerprint = sha256.Sum256(certificate.Raw)
			hello := peer.Identity
			hello.ProtocolVersion, hello.MinProtocolVersion, hello.JournalSchemaVersion = 1, 1, 1
			checkpoint := &agentwire.HelloResult{
				SessionId: hello.AgentId, ProtocolVersion: 1, ObservationMode: agentwire.Normal,
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			authority := &interruptedConfirmationAuthority{
				handoffAuthority: handoffAuthority{gatewayAuthority: gatewayAuthority{peer: peer}, checkpoint: checkpoint},
				cancel:           cancel, failure: test.failure,
			}
			g := &Gateway{Authority: authority, Compatibility: agentwire.Compatibility{
				Version: "0.1.0", MinProtocol: 1, Protocol: 1, JournalSchema: 1,
			}}
			s, wire := testStream(hello, &agentwire.JournalProof{})
			s.transport.cert = certificate
			if err := g.connect(context.WithValue(ctx, peerKey{}, s.transport), wire); err == nil {
				t.Fatal("interrupted confirmation returned success")
			}
			if authority.activeSession != "" || authority.closedSession != checkpoint.SessionId {
				t.Fatalf("active session = %q, closed session = %q, want cleanup of %q",
					authority.activeSession, authority.closedSession, checkpoint.SessionId)
			}
		})
	}
}

type interruptedConfirmationAuthority struct {
	handoffAuthority
	cancel                       context.CancelFunc
	failure                      error
	activeSession, closedSession string
}

func (a *interruptedConfirmationAuthority) Confirm(_ context.Context, _ Peer, cp *agentwire.HelloResult,
	_ *agentwire.JournalProof,
) (agentwire.ObservationMode, error) {
	a.activeSession = cp.SessionId
	if a.failure == nil {
		a.cancel()
	}
	return agentwire.Normal, a.failure
}

func (a *interruptedConfirmationAuthority) CloseSession(ctx context.Context, _ Peer, session string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	a.closedSession = session
	if a.activeSession == session {
		a.activeSession = ""
	}
	return nil
}

// R4: the gateway names the frame it was handling when it ended a session
// by its protobuf message name, never by the frame's content.
func TestInputStageNamesTheFrame(t *testing.T) {
	if got := inputStage(incoming{message: &agentwire.Heartbeat{SessionId: "secret"}}); got != "input:Heartbeat" {
		t.Fatalf("heartbeat stage %q", got)
	}
	if got := inputStage(incoming{err: errors.New("token=abc")}); got != "read" {
		t.Fatalf("read failure stage %q", got)
	}
}

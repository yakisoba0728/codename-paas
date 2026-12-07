package agent_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/codename-dev/codename/internal/agent/executor"
	"github.com/codename-dev/codename/internal/agent/journal"
	"github.com/codename-dev/codename/internal/agent/session"
	"github.com/codename-dev/codename/internal/cp/gateway"
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/workcodec"
)

type fixture struct {
	control       *control
	pki           certs
	client        *agentwire.Client
	serverVersion workcodec.Compatibility
	path          string
	engine        engine
}

func compatibility(version string, protocol uint32) workcodec.Compatibility {
	return workcodec.Compatibility{Version: version, Protocol: protocol, MinProtocol: 1, JournalSchema: journal.SchemaVersion,
		Capabilities: []string{"retire-tunnel"}}
}

func requirements() map[work.ActionKind]workcodec.ActionRequirement {
	return map[work.ActionKind]workcodec.ActionRequirement{work.ActionRetireTunnelConnector: {Version: "0.1.0", Capability: "retire-tunnel"}}
}

func newFixture(t *testing.T, version workcodec.Compatibility) fixture {
	t.Helper()
	return newFixtureInbox(t, version, nil)
}

// newFixtureInbox is newFixture whose gateway queues frames in the inbox inbox
// builds over the control fixture; nil queues them in the fixture directly.
func newFixtureInbox(t *testing.T, version workcodec.Compatibility, inbox func(*control) gateway.ReceiptInbox) fixture {
	t.Helper()
	pki := newPKI(t)
	c := newControl(t, pki)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); c.worker(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	var queue gateway.ReceiptInbox = c
	if inbox != nil {
		queue = inbox(c)
	}
	g := &gateway.Gateway{Authority: c, Inbox: queue, Relay: c, Compatibility: version, Actions: requirements()}
	server, err := g.Operations(pki.server, pki.roots)
	must(t, err)
	address := serve(t, server)
	client := newClient(t, address, pki, pki.client)
	return fixture{c, pki, client, version, filepath.Join(t.TempDir(), "agent.sqlite"), engine{applied: make(chan uint64, 8)}}
}

func serve(t *testing.T, server *http.Server) string {
	t.Helper()
	listener := httptest.NewUnstartedServer(server.Handler)
	listener.TLS = server.TLSConfig
	listener.Config = server
	listener.EnableHTTP2 = true
	listener.StartTLS()
	t.Cleanup(listener.Close)
	return listener.URL
}

func newClient(t *testing.T, address string, pki certs, certificate tls.Certificate) *agentwire.Client {
	t.Helper()
	client, err := agentwire.NewClient(address, pki.root, sha256.Sum256(pki.root.Raw), certificate)
	must(t, err)
	t.Cleanup(client.CloseIdleConnections)
	return client
}

func (f fixture) start(t *testing.T, version workcodec.Compatibility) (func(), <-chan error) {
	t.Helper()
	j, err := journal.Open(t.Context(), f.path, identity().AgentId)
	must(t, err)
	t.Cleanup(func() { must(t, j.Close()) })
	nodeKey := f.pki.client.PrivateKey.(ed25519.PrivateKey)
	pub := f.control.key.Public().(ed25519.PublicKey)
	s := session.Session{Client: f.client, Identity: identity(), Compatibility: version, Journal: j, Actions: requirements(), KeyID: nodeKeyID,
		Sign: func(_ context.Context, preimage []byte) ([]byte, error) { return ed25519.Sign(nodeKey, preimage), nil },
		Verify: func(_ context.Context, key string, preimage, signature []byte) error {
			if key != cpKeyID || !ed25519.Verify(pub, preimage, signature) {
				return errAuthority
			}
			return nil
		},
		Executor: executor.Executor{Journal: j, Bind: bind(pub), Runtime: f.engine},
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	stopped := make(chan struct{})
	go func() { defer close(stopped); err := s.Run(ctx); t.Logf("session ended: %v", err); done <- err }()
	stop := func() { cancel(); <-stopped }
	t.Cleanup(stop)
	return stop, done
}

func bind(pub ed25519.PublicKey) executor.Bind {
	return func(_ context.Context, w *agentv1.SignedEnvelope) (runtime.VerifiedEnvelope, error) {
		if w.KeyId != cpKeyID || !valid(pub, w, w.Signature) {
			return runtime.VerifiedEnvelope{}, errAuthority
		}
		install, _ := work.ParseID(w.InstallationId)
		org, _ := work.ParseID(w.OrgId)
		op, _ := work.ParseID(w.OperationId)
		target, _ := work.ParseID(w.TargetId)
		node, _ := work.ParseID(w.AgentId)
		resource, _ := work.ParseID(w.ResourceId)
		return runtime.BindVerifiedEnvelope(work.WorkKey{InstallationID: install, OrganizationID: org, OperationID: op, Step: work.StepNumber(w.Step), TargetID: target},
			work.TargetRef{TargetID: target, AgentID: node, Kind: work.RuntimeDocker},
			effect{work.ResourceRef{ID: resource, Generation: work.Generation(w.ResourceGeneration), Fence: work.ResourceFence(w.ResourceFence)}},
			work.Digest(w.WorkDigest))
	}
}

func envelope(t *testing.T, c *control, operation int, generation uint64, protocol uint32) *agentv1.SignedEnvelope {
	t.Helper()
	h := identity()
	now := time.Now()
	w := &agentv1.SignedEnvelope{InstallationId: h.InstallationId, OrgId: h.OrgId, AgentId: h.AgentId,
		TargetId: h.TargetId, TargetKind: h.TargetKind, Role: h.Roles[0], EnrollmentGeneration: 1, TrustGeneration: 1,
		PolicyGeneration: 1, Action: agentv1.Action_ACTION_RETIRE_TUNNEL_CONNECTOR, OperationId: uuid(operation), Step: 1,
		Sequence: generation, IssuedAt: workcodec.Timestamp(now), ExpiresAt: workcodec.Timestamp(now.Add(45 * time.Second)),
		KeyId: cpKeyID, Nonce: make([]byte, 32), LeaseFence: generation, SigningFormat: 1, ProtocolVersion: protocol,
		ResourceGeneration: generation, Scope: agentv1.WorkScope_WORK_SCOPE_ORGANIZATION, ResourceId: uuid(7),
		ResourceFence: generation, Attempt: 1, Input: &agentv1.WorkInput{Action: &agentv1.WorkInput_RetireTunnelConnector{
			RetireTunnelConnector: &agentv1.RetireTunnelConnector{TunnelId: uuid(7), GroupId: uuid(8)},
		}}}
	digest, err := workcodec.InputDigest(w.Input)
	must(t, err)
	w.InputDigest = append([]byte(nil), digest[:]...)
	digest, err = workcodec.WorkDigest(w)
	must(t, err)
	w.WorkDigest = digest[:]
	w.Signature, err = sign(c.key, w)
	must(t, err)
	return w
}

func wantPhase(t *testing.T, c *control, phase agentv1.ReceiptPhase) *agentv1.WorkReceipt {
	t.Helper()
	r := wait(t, c.commits)
	if r.ReceiptPhase != phase {
		t.Fatalf("got %s, want %s", r.ReceiptPhase, phase)
	}
	return r
}

func TestBothDirectionsAndOrderReversal(t *testing.T) {
	for _, versions := range [][2]workcodec.Compatibility{
		{compatibility("0.2.0", 2), compatibility("0.1.0", 1)},
		{compatibility("0.1.0", 1), compatibility("0.2.0", 2)},
	} {
		t.Run(versions[0].Version+"/"+versions[1].Version, func(t *testing.T) {
			f := newFixture(t, versions[0])
			_, done := f.start(t, versions[1])
			select {
			case <-f.control.opened:
			case err := <-done:
				t.Fatal(err)
			case <-time.After(7 * time.Second):
				t.Fatal("session didn't open")
			}
			f.control.work <- envelope(t, f.control, 20, 2, 1)
			wantPhase(t, f.control, workcodec.Accepted)
			wantPhase(t, f.control, workcodec.Completed)
			f.control.work <- envelope(t, f.control, 21, 1, 1)
			f.control.work <- envelope(t, f.control, 22, 3, 1)
			r := wantPhase(t, f.control, workcodec.Accepted)
			if r.OperationId != uuid(22) {
				t.Fatalf("stale work entered the journal: %s", r.OperationId)
			}
			wantPhase(t, f.control, workcodec.Completed)
			if wait(t, f.engine.applied) != 2 || wait(t, f.engine.applied) != 3 {
				t.Fatal("resource generation regressed")
			}
		})
	}
}

func TestRevocationAfterAcceptance(t *testing.T) {
	t.Log("PERF_QR_SETUP QR-14")
	v := compatibility("0.1.0", 1)
	f := newFixture(t, v)
	t.Log("PERF_QR_STARTED QR-14")
	f.control.revokeOnAccept.Store(true)
	_, done := f.start(t, v)
	wait(t, f.control.opened)
	f.control.work <- envelope(t, f.control, 20, 1, 1)
	wantPhase(t, f.control, workcodec.Accepted)
	if wait(t, done) == nil {
		t.Fatal("revoked stream survived")
	}
	if len(f.engine.applied) != 0 {
		t.Fatal("runtime called after revocation")
	}
}

func TestAckLostBeforeAndAfterCommit(t *testing.T) {
	for _, before := range []bool{true, false} {
		name := "after-commit"
		if before {
			name = "before-commit"
		}
		t.Run(name, func(t *testing.T) {
			v := compatibility("0.1.0", 1)
			f := newFixture(t, v)
			f.control.lostBeforeCommit.Store(before)
			f.control.lostAfterCommit.Store(!before)
			stop, done := f.start(t, v)
			wait(t, f.control.opened)
			w := envelope(t, f.control, 20, 1, 1)
			f.control.work <- w
			wantPhase(t, f.control, workcodec.Accepted)
			wait(t, f.engine.applied)
			if !before {
				wantPhase(t, f.control, workcodec.Completed)
			}
			// Both sides wait ReceiptAckWait for the lost ack before the
			// session ends.
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("expected interrupted stream")
				}
			case <-time.After(agentwire.ReceiptAckWait + 5*time.Second):
				t.Fatal("the session outlived the lost ack")
			}
			stop()
			f.start(t, v)
			wait(t, f.control.opened)
			if before {
				wantPhase(t, f.control, workcodec.Completed)
			}
			f.control.work <- w
			f.control.work <- envelope(t, f.control, 21, 2, 1)
			wantPhase(t, f.control, workcodec.Accepted)
			wantPhase(t, f.control, workcodec.Completed)
			if wait(t, f.engine.applied) != 2 || len(f.engine.applied) != 0 {
				t.Fatal("replayed envelope applied twice")
			}
		})
	}
}

func TestHistoryRegression(t *testing.T) {
	v := compatibility("0.1.0", 1)
	f := newFixture(t, v)
	stop, _ := f.start(t, v)
	wait(t, f.control.opened)
	f.control.work <- envelope(t, f.control, 20, 1, 1)
	wantPhase(t, f.control, workcodec.Accepted)
	wantPhase(t, f.control, workcodec.Completed)
	wait(t, f.engine.applied)

	// A clean reconnect persists the signed CP checkpoint even if the last ACK was in flight.
	stop()
	stop, _ = f.start(t, v)
	wait(t, f.control.opened)
	stop()

	f.control.mu.Lock()
	f.control.last, f.control.head = 0, [32]byte{}
	clear(f.control.watermarks)
	f.control.mu.Unlock()

	_, done := f.start(t, v)
	wait(t, f.control.proofs)
	wait(t, f.control.proofs)
	evidence := wait(t, f.control.proofs).HistoryRegression
	if evidence == nil || len(evidence.HelloSigningDigest) != sha256.Size {
		t.Fatal("missing independently signed history evidence")
	}
	if err := wait(t, done); !errors.Is(err, session.ErrDiverged) {
		t.Fatalf("got %v", err)
	}
	if len(f.engine.applied) != 0 || len(f.control.opened) != 0 {
		t.Fatal("regressed CP started work")
	}
}

func TestDuplicateIdentityQuarantinesBoth(t *testing.T) {
	v := compatibility("0.1.0", 1)
	f := newFixture(t, v)
	_, first := f.start(t, v)
	wait(t, f.control.opened)
	_, second := f.start(t, v)
	if wait(t, second) == nil {
		t.Fatal("competing identity opened a writable session")
	}
	f.control.work <- envelope(t, f.control, 20, 1, 1)
	if wait(t, first) == nil {
		t.Fatal("quarantined identity kept an open writable session")
	}
	_, third := f.start(t, v)
	if wait(t, third) == nil || len(f.control.opened) != 0 {
		t.Fatal("quarantine was bypassed")
	}
}

func TestRestoredJournalHasNoNewEffects(t *testing.T) {
	v := compatibility("0.1.0", 1)
	f := newFixture(t, v)
	original, err := journal.Open(t.Context(), f.path, identity().AgentId)
	must(t, err)
	head, err := original.Snapshot(t.Context())
	must(t, err)
	must(t, original.Close())
	dir, err := os.OpenRoot(filepath.Dir(f.path))
	must(t, err)
	defer func() { must(t, dir.Close()) }()
	backup, err := dir.ReadFile(filepath.Base(f.path))
	must(t, err)
	stop, _ := f.start(t, v)
	wait(t, f.control.opened)
	f.control.work <- envelope(t, f.control, 20, 1, 1)
	wantPhase(t, f.control, workcodec.Accepted)
	wantPhase(t, f.control, workcodec.Completed)
	wait(t, f.engine.applied)
	stop()
	must(t, dir.WriteFile("restored.sqlite", backup, 0600))
	f.path = filepath.Join(filepath.Dir(f.path), "restored.sqlite")
	f.start(t, v)
	wait(t, f.control.proofs)
	proof := wait(t, f.control.proofs)
	if proof.ReportProof.JournalCounter != 0 || proof.JournalInstance != head.Instance || proof.HistoryRegression != nil {
		t.Fatal("unexpected replacement journal state")
	}
	f.control.work <- envelope(t, f.control, 21, 2, 1)
	select {
	case <-f.engine.applied:
		t.Fatal("effect ran on restored journal")
	case <-time.After(100 * time.Millisecond):
	}
	if len(f.control.opened) != 0 {
		t.Fatal("restored journal registered writable")
	}
}

func TestForgedAndTamperedReportsDoNotCommit(t *testing.T) {
	for _, tamper := range []bool{false, true} {
		name := "forged"
		if tamper {
			name = "tampered"
		}
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, compatibility("0.1.0", 1))
			stream := f.client.Open(t.Context())
			defer func() { _ = stream.CloseRequest(); _ = stream.CloseResponse() }()
			h := identity()
			f.serverVersion.Apply(h)
			h.JournalInstance, h.JournalDigest, h.ClientNonce = uuid(10), make([]byte, 32), make([]byte, 32)
			must(t, stream.Send(h))
			msg, err := stream.Receive()
			must(t, err)
			cp := msg.(*agentv1.HelloResult)
			node := f.pki.client.PrivateKey.(ed25519.PrivateKey)
			p := &agentv1.ReportProof{SessionId: cp.SessionId, SessionChallenge: cp.SessionChallenge, AgentId: h.AgentId, KeyId: nodeKeyID}
			j := &agentv1.JournalProof{JournalInstance: h.JournalInstance, JournalDigest: h.JournalDigest,
				PreviousJournalDigest: h.JournalDigest, SessionChallenge: cp.SessionChallenge, ReportProof: p}
			p.Signature, err = sign(node, j)
			must(t, err)
			must(t, stream.Send(j))
			p = workcodec.Clone(p)
			p.ReportSequence, p.JournalCounter = 1, 1
			value := sha256.Sum256([]byte("fixture work"))
			r := &agentv1.WorkReceipt{OperationId: uuid(20), AgentId: h.AgentId, TargetId: h.TargetId,
				Step: 1, Sequence: 1, ReportProof: p, WorkDigest: value[:], ReceiptPhase: workcodec.Completed, TrustGeneration: 1, EnrollmentGeneration: 1}
			if tamper {
				p.Signature, err = sign(node, r)
				must(t, err)
				r.Code = hex.EncodeToString([]byte("tampered"))
			} else {
				p.Signature = make([]byte, ed25519.SignatureSize)
			}
			must(t, stream.Send(r))
			if _, err := stream.Receive(); err == nil {
				t.Fatal("forged report gained ACK")
			}
			if f.control.invalid.Load() != 1 || len(f.control.commits) != 0 {
				t.Fatal("invalid report was not rejected by worker")
			}
		})
	}
}

func TestIdleRevocationClosesStream(t *testing.T) {
	t.Log("PERF_QR_SETUP QR-14")
	v := compatibility("0.1.0", 1)
	f := newFixture(t, v)
	t.Log("PERF_QR_STARTED QR-14")
	_, done := f.start(t, v)
	wait(t, f.control.opened)
	revokedAt := time.Now()
	f.control.revoked.Store(true)
	select {
	case err := <-done:
		elapsed := time.Since(revokedAt)
		t.Logf("PERF_STREAM_REVOCATION_SECONDS %.6f", elapsed.Seconds())
		if err == nil || elapsed > time.Minute {
			t.Fatalf("revoked stream closed incorrectly: %v", err)
		}
	case <-time.After(time.Minute):
		t.Fatal("idle stream survived beyond the revocation deadline")
	}

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	stream := f.client.Open(ctx)
	defer func() { _ = stream.CloseRequest(); _ = stream.CloseResponse() }()
	hello := identity()
	v.Apply(hello)
	hello.JournalInstance, hello.JournalDigest, hello.ClientNonce = uuid(10), make([]byte, 32), make([]byte, 32)
	// A rejected connection can report EOF on Send before Receive returns the status.
	if err := stream.Send(hello); err != nil && !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	if _, err := stream.Receive(); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("reconnect with the revoked certificate returned %v", err)
	}
}

func TestUnsupportedVersionNeverDispatches(t *testing.T) {
	f := newFixture(t, compatibility("0.4.0", 3))
	_, done := f.start(t, compatibility("0.1.0", 1))
	proof := wait(t, f.control.proofs)
	if proof.HistoryRegression != nil {
		t.Fatal("version mismatch was treated as a data regression")
	}
	select {
	case <-f.control.opened:
		t.Fatal("incompatible agent was registered for work")
	case err := <-done:
		t.Fatalf("incompatible agent lost observation access: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
}

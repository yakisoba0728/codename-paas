package gateway

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/codename-dev/codename/internal/transport/agentwire"
)

type stream struct {
	agentwire.AgentReceiver
	transport peerTransport
}

func (s stream) Send(frame agentwire.Message) error {
	if err := s.transport.response.SetWriteDeadline(time.Now().Add(checkTimeout)); err != nil {
		return err
	}
	defer func() { _ = s.transport.response.SetWriteDeadline(time.Time{}) }()
	return s.AgentReceiver.Send(frame)
}

type incoming struct {
	message agentwire.Message
	err     error
}

func (g *Gateway) connect(parent context.Context, wire agentwire.AgentReceiver) error {
	transport, ok := parent.Value(peerKey{}).(peerTransport)
	if !ok {
		return agentwire.Denied()
	}
	peer, err := g.authenticate(parent, transport.cert)
	if err != nil {
		return err
	}
	peer.remote = transport.remote
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	s := stream{wire, transport}
	hello, err := readHello(s, peer)
	if err != nil {
		return err
	}
	handshake, err := g.handshake(ctx, s, peer, hello)
	conn := &connection{ctx: ctx, cancel: cancel, peer: peer}
	if handshake.checkpoint != nil {
		defer g.finishConnection(ctx, conn, handshake.checkpoint.SessionId)
	}
	if err != nil {
		return err
	}
	if handshake.mode == agentwire.Normal && handshake.renewalProof == nil {
		if err := g.promote(ctx, conn, handshake.checkpoint.SessionId); err != nil {
			return err
		}
	}
	go g.watch(ctx, conn)
	proof := handshake.checkpoint.CheckpointProof
	if handshake.renewalProof != nil && (proof == nil || proof.ExpiresAt.CheckValid() != nil) {
		return agentwire.Denied()
	}
	if handshake.mode != agentwire.Normal {
		code := "observe-only"
		if handshake.mode == agentwire.Diverged {
			code = "journal-diverged"
		}
		if err := s.Send(&agentwire.ProtocolProblem{Code: code}); err != nil {
			return err
		}
	}
	active := live{peer: peer, hello: hello, connection: conn, checkpoint: handshake.checkpoint,
		mode: handshake.mode, renewalProof: handshake.renewalProof}
	return g.relay(ctx, s, active)
}

func readHello(s stream, peer Peer) (*agentwire.Hello, error) {
	if err := s.transport.response.SetReadDeadline(time.Now().Add(checkTimeout)); err != nil {
		return nil, err
	}
	frame, err := s.Receive()
	hello, ok := frame.(*agentwire.Hello)
	if err != nil || !ok || !SameIdentity(peer.Identity, hello) || len(hello.ClientNonce) != 32 ||
		hello.JournalInstance == "" || len(hello.JournalDigest) != 32 {
		return nil, agentwire.Denied()
	}
	return hello, nil
}

type sessionHandshake struct {
	checkpoint   *agentwire.HelloResult
	renewalProof *agentwire.JournalProof
	mode         agentwire.ObservationMode
}

func (g *Gateway) handshake(ctx context.Context, s stream, peer Peer, hello *agentwire.Hello) (sessionHandshake, error) {
	compatibility := g.Compatibility
	switch {
	case slices.Equal(hello.Roles, []agentwire.AgentRole{agentwire.ClusterConnector}):
		compatibility = agentwire.KubernetesCompatibility(compatibility)
	case slices.Equal(hello.Roles, []agentwire.AgentRole{agentwire.EdgeRole}) &&
		slices.Contains(compatibility.Capabilities, agentwire.EdgeRouteCapability):
		compatibility.Version = agentwire.HeldRetryEdgeVersion
	}
	version, capabilities, _ := compatibility.Negotiate(hello)
	bounded, cancel := context.WithTimeout(ctx, checkTimeout)
	cp, err := g.Authority.Checkpoint(bounded, peer, hello, version, capabilities)
	cancel()
	if err != nil || cp == nil || cp.ProtocolVersion != version {
		return sessionHandshake{}, agentwire.Denied()
	}
	if err := s.Send(cp); err != nil {
		return sessionHandshake{}, err
	}
	if err := s.transport.response.SetReadDeadline(time.Now().Add(checkTimeout)); err != nil {
		return sessionHandshake{}, err
	}
	frame, err := s.Receive()
	proof, ok := frame.(*agentwire.JournalProof)
	if err != nil || !ok {
		return sessionHandshake{}, agentwire.Denied()
	}
	if err := s.transport.response.SetReadDeadline(time.Time{}); err != nil {
		return sessionHandshake{}, err
	}
	if peer.pendingRenewal() && version != 0 && cp.ObservationMode == agentwire.Normal && proof.HistoryRegression == nil {
		return sessionHandshake{checkpoint: cp, renewalProof: proof, mode: agentwire.Normal}, ctx.Err()
	}
	bounded, cancel = context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	mode, err := g.Authority.Confirm(bounded, peer, cp, proof)
	if err != nil {
		// The signer may have committed before the confirmation response was lost.
		return sessionHandshake{checkpoint: cp}, agentwire.Denied()
	}
	if mode != agentwire.Diverged && (version == 0 || cp.ObservationMode != agentwire.Normal) {
		mode = cp.ObservationMode
		if mode == agentwire.Normal {
			mode = agentwire.ObserveOnly
		}
	}
	if proof.HistoryRegression != nil || mode == agentwire.Diverged {
		mode = agentwire.Diverged
	}
	return sessionHandshake{checkpoint: cp, mode: mode}, ctx.Err()
}

func (g *Gateway) watch(ctx context.Context, conn *connection) {
	timer := time.NewTicker(checkInterval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if err := g.check(ctx, conn.peer, ""); err != nil {
				conn.failure.record(err)
				conn.cancel()
				return
			}
		}
	}
}

func (g *Gateway) check(ctx context.Context, peer Peer, session string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if time.Now().After(peer.ExpiresAt) {
		return ended(reasonCertExpired, agentwire.Denied())
	}
	bounded, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	err := retryCheck(bounded, reasonAuthorityUnavailable, func(ctx context.Context) error {
		err := g.Authority.Check(ctx, peer, session)
		if err != nil && deniedByAuthority(err) {
			return ended(reasonAuthorityDenied, agentwire.Denied())
		}
		return err
	})
	if err != nil {
		return err
	}
	if err := g.checkQuarantine(bounded, peer); err != nil {
		return err
	}
	return bounded.Err()
}

type live struct {
	connection   *connection
	peer         Peer
	hello        *agentwire.Hello
	checkpoint   *agentwire.HelloResult
	mode         agentwire.ObservationMode
	renewalProof *agentwire.JournalProof
	inputClosed  <-chan struct{}
	inventory    *inventorySession
	resources    *resourceReports
}

func (l live) scope() Scope {
	h := l.peer.Identity
	return Scope{h.InstallationId, h.OrgId, h.AgentId, l.checkpoint.SessionId, h.EnrollmentGeneration, h.TrustGeneration}
}

func receive(ctx context.Context, s stream, inputClosed chan<- struct{}, onReadEnd func(error)) (<-chan incoming, <-chan struct{}) {
	frames := make(chan incoming)
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		defer close(frames)
		for {
			frame, err := s.Receive()
			if err != nil {
				close(inputClosed)
				onReadEnd(err)
			}
			select {
			case frames <- incoming{frame, err}:
			case <-ctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()
	return frames, stopped
}

type relayState struct {
	work            <-chan *agentwire.SignedEnvelope
	logs            <-chan *agentwire.DataStreamGrant
	started         bool
	replayAdmitted  bool
	replayAdmission sync.Mutex
	preparedLease   *agentwire.SessionLease
	renewalTimer    *time.Timer
	renewalDeadline time.Time
	leaseSequence   uint64
	inventory       inventorySession
	resources       resourceReports
}

func (g *Gateway) relayReader(ctx context.Context, cancel context.CancelFunc, s stream, l live,
	inputClosed chan struct{}) (<-chan incoming, <-chan struct{}, func()) {
	eof := make(chan struct{})
	frames, stopped := receive(ctx, s, inputClosed, func(err error) {
		if errors.Is(err, io.EOF) {
			close(eof)
		}
		if l.renewalProof != nil {
			cancel()
		}
	})
	stop := func() {
		cancel()
		_ = s.transport.stopRead()
		<-stopped
	}
	return frames, eof, stop
}

func (g *Gateway) watchRenewal(ctx context.Context, cancel context.CancelFunc, l live, state *relayState) func() {
	if l.renewalProof == nil {
		return func() {}
	}
	cleared := make(chan struct{})
	context.AfterFunc(ctx, func() {
		defer close(cleared)
		state.replayAdmission.Lock()
		defer state.replayAdmission.Unlock()
		g.clearRenewalReplay(ctx, l)
	})
	state.renewalDeadline = l.checkpoint.CheckpointProof.ExpiresAt.AsTime()
	state.renewalTimer = time.AfterFunc(time.Until(state.renewalDeadline), cancel)
	return func() {
		state.renewalTimer.Stop()
		<-cleared
	}
}

func (g *Gateway) relay(parent context.Context, s stream, l live) (err error) {
	// stage names what the gateway was doing when it ended the session; it
	// and the Connect code are fixed labels, so the warning carries no raw error.
	stage := "canceled"
	defer logRelayEnd(parent, l, &stage, &err)
	ctx, cancel := context.WithCancel(parent)
	var state relayState
	finishRenewal := g.watchRenewal(ctx, cancel, l, &state)
	defer finishRenewal()
	inputClosed := make(chan struct{})
	l.inputClosed = inputClosed
	frames, eof, stop := g.relayReader(ctx, cancel, s, l, inputClosed)
	defer stop()
	l.inventory, l.resources = &state.inventory, &state.resources
	defer g.flushInventoryDrops(ctx, l, &state.inventory)
	var auditExpiry <-chan time.Time
	if agentwire.KubernetesInventoryPeer(l.hello) {
		ticker := time.NewTicker(inventoryDropWindow)
		defer ticker.Stop()
		defer func() { g.flushInventoryAudits(ctx, l, &state.inventory, time.Now(), true) }()
		auditExpiry = ticker.C
	}
	for {
		select {
		case <-ctx.Done():
			return relayEnd(eof, l.connection)
		case input, open := <-frames:
			if !open || errors.Is(input.err, io.EOF) {
				return nil
			}
			stage = inputStage(input)
			if err := g.relayInput(ctx, s, l, &state, input); err != nil {
				return err
			}
		case now := <-auditExpiry:
			g.flushInventoryAudits(ctx, l, &state.inventory, now, false)
		case grant, open := <-state.logs:
			stage = "log-grant"
			if err := g.dispatchLogGrant(ctx, s, l, &state, grant, open); err != nil {
				return err
			}
		case envelope, open := <-state.work:
			if !open {
				state.work = nil
				continue
			}
			stage = "dispatch"
			if err := g.dispatch(ctx, s, l, envelope); err != nil {
				return err
			}
		}
		stage = "canceled"
	}
}

// logRelayEnd warns when the gateway ended the session; a stream the agent
// closes returns nil and logs nothing. reason is the fixed label of a refused
// session check (cert-expired, authority-denied, ...) or "none".
func logRelayEnd(ctx context.Context, l live, stage *string, err *error) {
	if *err != nil {
		slog.WarnContext(ctx, "agent session ended by the gateway", "agent_id", l.scope().Agent,
			"stage", *stage, "code", agentwire.StreamEndCode(*err), "reason", endReason(*err))
	}
}

// inputStage names an agent frame by its protobuf message name, or "read"
// when the frame could not be read.
func inputStage(in incoming) string {
	if in.err != nil || in.message == nil {
		return "read"
	}
	return "input:" + string(in.message.ProtoReflect().Descriptor().Name())
}

func relayEnd(eof <-chan struct{}, conn *connection) error {
	select {
	case <-eof:
		return nil
	default:
	}
	if conn != nil {
		if err := conn.failure.cause(); err != nil {
			return err
		}
	}
	return agentwire.Denied()
}

func (g *Gateway) relayInput(ctx context.Context, s stream, l live, state *relayState, in incoming) error {
	if in.err != nil {
		return in.err
	}
	if l.renewalProof != nil && !state.started {
		if err := g.relayRenewalInput(ctx, s, l, state, in.message); err != nil {
			return err
		}
	} else if err := g.relayEstablishedInput(ctx, s, l, state, in.message); err != nil {
		return err
	}
	if !state.started && state.leaseSequence > 0 {
		state.started = true
		state.work = g.Relay.Work(ctx, l.scope())
		if g.Logs != nil && g.LogGrants != nil {
			g.bindLogSession(l.connection, l.checkpoint.SessionId)
			state.logs = g.LogGrants(ctx, l.scope())
		}
	}
	return nil
}

func (g *Gateway) relayEstablishedInput(ctx context.Context, s stream, l live, state *relayState, message agentwire.Message) error {
	if report, ok := message.(*agentwire.Observation); ok && report.KubernetesInventory != nil {
		allowed, err := g.admitInventory(ctx, l, &state.inventory)
		if !allowed {
			return err
		}
	}
	return g.handle(ctx, s, l, message, &state.leaseSequence)
}

func (g *Gateway) relayRenewalInput(ctx context.Context, s stream, l live, state *relayState, message agentwire.Message) error {
	switch message := message.(type) {
	case *agentwire.Heartbeat:
		return g.renewalHeartbeat(ctx, s, l, state, message)
	case *agentwire.Receipt:
		if state.preparedLease != nil {
			return agentwire.Denied()
		}
		if err := g.admitRenewalReplay(ctx, l, state); err != nil {
			return err
		}
		return g.handle(ctx, s, l, message, &state.leaseSequence)
	default:
		return agentwire.Denied()
	}
}

func (g *Gateway) admitRenewalReplay(ctx context.Context, l live, state *relayState) error {
	if state.replayAdmitted {
		return nil
	}
	state.replayAdmission.Lock()
	defer state.replayAdmission.Unlock()
	if ctx.Err() != nil {
		return agentwire.Denied()
	}
	authority, ok := g.Authority.(interface {
		ConfirmRenewalReplay(context.Context, Peer, *agentwire.HelloResult, *agentwire.JournalProof) error
	})
	if !ok {
		return agentwire.Denied()
	}
	bounded, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	if err := authority.ConfirmRenewalReplay(bounded, l.peer, l.checkpoint, l.renewalProof); err != nil {
		return agentwire.Denied()
	}
	state.replayAdmitted = true
	return nil
}

func (g *Gateway) clearRenewalReplay(ctx context.Context, l live) {
	authority, ok := g.Authority.(interface {
		ClearRenewalReplay(context.Context, Peer, string) error
	})
	if !ok {
		return
	}
	bounded, cancel := context.WithTimeout(context.WithoutCancel(ctx), checkTimeout)
	defer cancel()
	_ = authority.ClearRenewalReplay(bounded, l.peer, l.checkpoint.SessionId)
}

func (g *Gateway) renewalHeartbeat(ctx context.Context, s stream, l live, state *relayState, h *agentwire.Heartbeat) error {
	if !validHeartbeat(l, h, 0) {
		return agentwire.Denied()
	}
	if err := g.check(ctx, l.peer, l.checkpoint.SessionId); err != nil {
		return err
	}
	select {
	case <-l.inputClosed:
		return agentwire.Denied()
	default:
	}
	authority, ok := g.Authority.(interface {
		LeaseRenewal(context.Context, Peer, *agentwire.HelloResult, *agentwire.JournalProof, *agentwire.Heartbeat, *agentwire.SessionLease) (*agentwire.SessionLease, error)
	})
	if !ok {
		return agentwire.Denied()
	}
	bounded, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	lease, err := authority.LeaseRenewal(bounded, l.peer, l.checkpoint, l.renewalProof, h, state.preparedLease)
	if err != nil {
		return agentwire.Denied()
	}
	// A returned final lease means the signer already committed the takeover.
	confirmed := state.preparedLease != nil && lease != nil
	if confirmed {
		state.renewalTimer.Stop()
		if err := g.promote(ctx, l.connection, l.checkpoint.SessionId); err != nil {
			return err
		}
	}
	if bounded.Err() != nil {
		return agentwire.Denied()
	}
	if lease == nil {
		return s.Send(&agentwire.ProtocolProblem{Code: "observe-only"})
	}
	if !validLease(lease, h) {
		return agentwire.Denied()
	}
	if !confirmed {
		if expiry := lease.ExpiresAt.AsTime(); expiry.Before(state.renewalDeadline) && state.renewalTimer.Stop() {
			state.renewalDeadline = expiry
			state.renewalTimer.Reset(time.Until(expiry))
		}
		state.preparedLease = lease
	}
	if err := s.Send(lease); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return agentwire.Denied()
	}
	if confirmed {
		state.leaseSequence = h.Sequence
	}
	return nil
}

func (g *Gateway) dispatchLogGrant(ctx context.Context, s stream, l live, state *relayState, grant *agentwire.DataStreamGrant, open bool) error {
	if !open {
		state.logs = nil
		return nil
	}
	if grant == nil || grant.SessionId != l.checkpoint.SessionId ||
		grant.AgentId != l.peer.Identity.AgentId || grant.TrustGeneration != l.checkpoint.TrustGeneration {
		return nil
	}
	if err := g.check(ctx, l.peer, l.checkpoint.SessionId); err != nil {
		return err
	}
	return s.Send(grant)
}

func (g *Gateway) dispatch(ctx context.Context, s stream, l live, envelope *agentwire.SignedEnvelope) error {
	if envelope == nil || envelope.ProtocolVersion != l.checkpoint.ProtocolVersion {
		return nil
	}
	action, err := agentwire.EnvelopeAction(envelope)
	actions := g.Actions
	if agentwire.KubernetesInventoryPeer(l.hello) {
		actions = g.ClusterActions
	}
	if err != nil || !actions[action].Allows(l.hello.AgentVersion, l.checkpoint.Capabilities) ||
		!agentwire.AllowsRestartInput(envelope, l.checkpoint.Capabilities) ||
		!agentwire.AllowsRouteTransitionInput(envelope, l.checkpoint.Capabilities) {
		return nil
	}
	if err := g.check(ctx, l.peer, l.checkpoint.SessionId); err != nil {
		return err
	}
	if authority, ok := g.Authority.(interface {
		CheckWork(context.Context, Peer) (bool, error)
	}); ok {
		bounded, cancel := context.WithTimeout(ctx, checkTimeout)
		defer cancel()
		allowed, err := authority.CheckWork(bounded, l.peer)
		if err != nil || !allowed {
			return err
		}
	}
	return s.Send(envelope)
}

func (g *Gateway) handle(ctx context.Context, s stream, l live, frame agentwire.Message, leaseSequence *uint64) error {
	bounded, cancel := context.WithTimeout(ctx, frameBound(frame))
	defer cancel()
	return g.handleFrame(bounded, s, l, frame, leaseSequence)
}

// frameBound is how long the gateway handles one frame. A receipt inserts
// within checkTimeout, waits for its ack as long as the node does
// (agentwire.ReceiptAckWait, D-055 2항) and checks the session again within
// checkTimeout before it relays the ack; every other frame keeps 2*checkTimeout.
func frameBound(frame agentwire.Message) time.Duration {
	if _, ok := frame.(*agentwire.Receipt); ok {
		return 2*checkTimeout + agentwire.ReceiptAckWait
	}
	return 2 * checkTimeout
}

func (g *Gateway) handleFrame(ctx context.Context, s stream, l live, frame agentwire.Message, leaseSequence *uint64) error {
	switch message := frame.(type) {
	case *agentwire.Heartbeat:
		return g.lease(ctx, s, l, message, leaseSequence)
	case *agentwire.Receipt:
		return g.receipt(ctx, s, l, message)
	case *agentwire.Observation:
		return g.receiveObservation(ctx, s, l, message)
	case *agentwire.SealingKeyRotationRequest:
		return g.beginRotation(ctx, s, l, message)
	case *agentwire.SealingKeyRotation:
		return g.finishRotation(ctx, s, l, message)
	case *agentwire.CertificateRenewal:
		if g.Renewal == nil {
			return agentwire.Denied()
		}
		if err := g.check(ctx, l.peer, l.checkpoint.SessionId); err != nil {
			return err
		}
		result, err := g.Renewal.Renew(ctx, l.peer, message)
		if err != nil || result == nil {
			return agentwire.Denied()
		}
		return s.Send(result)
	default:
		return agentwire.Denied()
	}
}

func validHeartbeat(l live, h *agentwire.Heartbeat, last uint64) bool {
	return l.mode == agentwire.Normal && h.Sequence > last &&
		h.SessionId == l.checkpoint.SessionId && h.TrustGeneration == l.checkpoint.TrustGeneration &&
		h.EnrollmentGeneration == l.checkpoint.EnrollmentGeneration
}

func validLease(lease *agentwire.SessionLease, h *agentwire.Heartbeat) bool {
	return lease.Sequence == h.Sequence && lease.ExpiresAt.CheckValid() == nil && time.Now().Before(lease.ExpiresAt.AsTime())
}

func (g *Gateway) lease(ctx context.Context, s stream, l live, h *agentwire.Heartbeat, last *uint64) error {
	if !validHeartbeat(l, h, *last) {
		return agentwire.Denied()
	}
	if err := g.check(ctx, l.peer, l.checkpoint.SessionId); err != nil {
		return err
	}
	bounded, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	lease, err := g.Authority.Lease(bounded, l.peer, l.checkpoint, h)
	if err != nil || bounded.Err() != nil {
		return agentwire.Denied()
	}
	if lease == nil {
		return s.Send(&agentwire.ProtocolProblem{Code: "observe-only"})
	}
	if !validLease(lease, h) {
		return agentwire.Denied()
	}
	if err := s.Send(lease); err != nil {
		return err
	}
	*last = h.Sequence
	return nil
}

func (g *Gateway) receipt(ctx context.Context, s stream, l live, receipt *agentwire.Receipt) error {
	scope, proof := l.scope(), receipt.ReportProof
	if proof == nil || proof.AgentId != scope.Agent || proof.SessionId != scope.Session ||
		receipt.AgentId != scope.Agent || receipt.TargetId != l.peer.Identity.TargetId ||
		receipt.EnrollmentGeneration != scope.EnrollmentGeneration || receipt.TrustGeneration != scope.TrustGeneration {
		return ended(reasonReceiptMismatch, agentwire.Denied())
	}
	if err := g.check(ctx, l.peer, l.checkpoint.SessionId); err != nil {
		return err
	}
	body, err := agentwire.Encode(receipt)
	if err != nil {
		return agentwire.Denied()
	}
	inserted, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	if err := g.Inbox.Insert(inserted, scope, body); err != nil {
		return agentwire.Unavailable()
	}
	// The worker commits the receipt and the signer signs its ack. The node
	// waits agentwire.ReceiptAckWait for it before it ends the session, so
	// the gateway waits as long instead of ending the session first.
	waiting, stop := context.WithTimeout(ctx, agentwire.ReceiptAckWait)
	defer stop()
	started := time.Now()
	ack, err := g.Authority.AwaitAck(waiting, l.peer, scope, proof.ReportSequence)
	waited := time.Since(started)
	if err != nil || ack == nil {
		slog.WarnContext(ctx, "receipt ack not committed in time; the node sends the receipt again on its next session",
			"agent_id", scope.Agent, "report_sequence", proof.ReportSequence, "waited", waited.Round(time.Millisecond), "error", err)
		return agentwire.Unavailable()
	}
	if waited > checkTimeout {
		slog.WarnContext(ctx, "slow receipt ack", "agent_id", scope.Agent, "report_sequence", proof.ReportSequence,
			"waited", waited.Round(time.Millisecond))
	}
	checked, cancelCheck := context.WithTimeout(ctx, checkTimeout)
	defer cancelCheck()
	if err := g.check(checked, l.peer, l.checkpoint.SessionId); err != nil {
		return err
	}
	return s.Send(ack)
}

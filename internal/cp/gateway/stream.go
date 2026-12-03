package gateway

import (
	"context"
	"errors"
	"io"
	"slices"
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
	conn, err := g.reserve(ctx, peer, cancel)
	if err != nil {
		return err
	}
	defer g.release(conn)
	go g.watch(ctx, conn)
	checkpoint, mode, err := g.handshake(ctx, s, peer, hello)
	if err != nil {
		return err
	}
	if mode == agentwire.Normal {
		g.activate(conn)
	} else {
		code := "observe-only"
		if mode == agentwire.Diverged {
			code = "journal-diverged"
		}
		if err := s.Send(&agentwire.ProtocolProblem{Code: code}); err != nil {
			return err
		}
	}
	active := live{peer: peer, checkpoint: checkpoint, hello: hello, mode: mode, connection: conn}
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

func (g *Gateway) handshake(ctx context.Context, s stream, peer Peer, hello *agentwire.Hello) (*agentwire.HelloResult, agentwire.ObservationMode, error) {
	compatibility := g.Compatibility
	switch {
	case slices.Equal(hello.Roles, []agentwire.AgentRole{agentwire.ClusterConnector}):
		compatibility = agentwire.KubernetesCompatibility(compatibility)
	case slices.Equal(hello.Roles, []agentwire.AgentRole{agentwire.EdgeRole}) &&
		slices.Contains(compatibility.Capabilities, agentwire.EdgeRouteCapability):
		compatibility.Version = agentwire.EdgeRouteRequirement().Version
	}
	version, capabilities, _ := compatibility.Negotiate(hello)
	bounded, cancel := context.WithTimeout(ctx, checkTimeout)
	cp, err := g.Authority.Checkpoint(bounded, peer, hello, version, capabilities)
	cancel()
	if err != nil || cp == nil || cp.ProtocolVersion != version {
		return nil, 0, agentwire.Denied()
	}
	if err := s.Send(cp); err != nil {
		return nil, 0, err
	}
	if err := s.transport.response.SetReadDeadline(time.Now().Add(checkTimeout)); err != nil {
		return nil, 0, err
	}
	frame, err := s.Receive()
	proof, ok := frame.(*agentwire.JournalProof)
	if err != nil || !ok {
		return nil, 0, agentwire.Denied()
	}
	if err := s.transport.response.SetReadDeadline(time.Time{}); err != nil {
		return nil, 0, err
	}
	bounded, cancel = context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	mode, err := g.Authority.Confirm(bounded, peer, cp, proof)
	if err != nil {
		return nil, 0, agentwire.Denied()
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
	return cp, mode, ctx.Err()
}

func (g *Gateway) watch(ctx context.Context, conn *connection) {
	timer := time.NewTicker(checkInterval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if g.check(ctx, conn.peer, "") != nil {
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
		return agentwire.Denied()
	}
	bounded, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	if err := g.Authority.Check(bounded, peer, session); err != nil {
		return agentwire.Denied()
	}
	if err := g.checkQuarantine(bounded, peer); err != nil {
		return err
	}
	return bounded.Err()
}

type live struct {
	connection *connection
	peer       Peer
	hello      *agentwire.Hello
	checkpoint *agentwire.HelloResult
	mode       agentwire.ObservationMode
	inventory  *inventorySession
	resources  *resourceReports
}

func (l live) scope() Scope {
	h := l.peer.Identity
	return Scope{h.InstallationId, h.OrgId, h.AgentId, l.checkpoint.SessionId, h.EnrollmentGeneration, h.TrustGeneration}
}

func receive(ctx context.Context, s stream) (<-chan incoming, <-chan struct{}) {
	frames := make(chan incoming)
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		defer close(frames)
		for {
			frame, err := s.Receive()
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
	work          <-chan *agentwire.SignedEnvelope
	logs          <-chan *agentwire.DataStreamGrant
	started       bool
	leaseSequence uint64
	inventory     inventorySession
	resources     resourceReports
}

func (g *Gateway) relay(ctx context.Context, s stream, l live) error {
	ctx, cancel := context.WithCancel(ctx)
	frames, stopped := receive(ctx, s)
	defer func() { cancel(); _ = s.transport.stopRead(); <-stopped }()
	var state relayState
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
			return agentwire.Denied()
		case input, open := <-frames:
			if !open || errors.Is(input.err, io.EOF) {
				return nil
			}
			if err := g.relayInput(ctx, s, l, &state, input); err != nil {
				return err
			}
		case now := <-auditExpiry:
			g.flushInventoryAudits(ctx, l, &state.inventory, now, false)
		case grant, open := <-state.logs:
			if err := g.dispatchLogGrant(ctx, s, l, &state, grant, open); err != nil {
				return err
			}
		case envelope, open := <-state.work:
			if !open {
				state.work = nil
				continue
			}
			if err := g.dispatch(ctx, s, l, envelope); err != nil {
				return err
			}
		}
	}
}

func (g *Gateway) relayInput(ctx context.Context, s stream, l live, state *relayState, in incoming) error {
	if in.err != nil {
		return in.err
	}
	if report, ok := in.message.(*agentwire.Observation); ok && report.KubernetesInventory != nil {
		allowed, err := g.admitInventory(ctx, l, &state.inventory)
		if !allowed {
			return err
		}
	}
	if err := g.handle(ctx, s, l, in.message, &state.leaseSequence); err != nil {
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
		!agentwire.AllowsRestartInput(envelope, l.checkpoint.Capabilities) {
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
	bounded, cancel := context.WithTimeout(ctx, 2*checkTimeout)
	defer cancel()
	return g.handleFrame(bounded, s, l, frame, leaseSequence)
}

func (g *Gateway) handleFrame(ctx context.Context, s stream, l live, frame agentwire.Message, leaseSequence *uint64) error {
	switch message := frame.(type) {
	case *agentwire.Heartbeat:
		return g.lease(ctx, s, l, message, leaseSequence)
	case *agentwire.Receipt:
		return g.receipt(ctx, s, l, message)
	case *agentwire.Observation:
		if _, ok := agentwire.ClusterVerificationStatus(message); ok {
			return g.clusterVerification(ctx, l, message)
		}
		if message.KubernetesInventory != nil {
			return g.inventory(ctx, s, l, message, time.Now())
		}
		if workloadEvidencePeer(l) {
			return g.recordWorkloadEvidence(ctx, s, l, message, time.Now())
		}
		if agentwire.KubernetesInventoryPeer(l.peer.Identity) || edgeObservationPeer(l) {
			return g.recordResourceObservation(ctx, s, l, message, time.Now())
		}
		return g.Relay.Observe(ctx, l.scope(), message)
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

func (g *Gateway) lease(ctx context.Context, s stream, l live, h *agentwire.Heartbeat, last *uint64) error {
	if l.mode != agentwire.Normal || h.Sequence <= *last ||
		h.SessionId != l.checkpoint.SessionId || h.TrustGeneration != l.checkpoint.TrustGeneration ||
		h.EnrollmentGeneration != l.checkpoint.EnrollmentGeneration {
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
	if lease.Sequence != h.Sequence {
		return agentwire.Denied()
	}
	*last = h.Sequence
	return s.Send(lease)
}

func (g *Gateway) receipt(ctx context.Context, s stream, l live, receipt *agentwire.Receipt) error {
	scope, proof := l.scope(), receipt.ReportProof
	if proof == nil || proof.AgentId != scope.Agent || proof.SessionId != scope.Session ||
		receipt.AgentId != scope.Agent || receipt.TargetId != l.peer.Identity.TargetId ||
		receipt.EnrollmentGeneration != scope.EnrollmentGeneration || receipt.TrustGeneration != scope.TrustGeneration {
		return agentwire.Denied()
	}
	if err := g.check(ctx, l.peer, l.checkpoint.SessionId); err != nil {
		return err
	}
	body, err := agentwire.Encode(receipt)
	if err != nil {
		return agentwire.Denied()
	}
	bounded, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	if err := g.Inbox.Insert(bounded, scope, body); err != nil {
		return agentwire.Unavailable()
	}
	ack, err := g.Authority.AwaitAck(bounded, l.peer, scope, proof.ReportSequence)
	if err != nil || ack == nil {
		return agentwire.Unavailable()
	}
	if err := g.check(bounded, l.peer, l.checkpoint.SessionId); err != nil {
		return err
	}
	return s.Send(ack)
}

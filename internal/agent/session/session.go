// Package session runs the node side of the outbound authenticated stream.
package session

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"slices"
	"sync/atomic"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/workcodec"
)

// handshakeWait bounds the handshake from opening the stream to proving the journal.
const handshakeWait = 15 * time.Second

var (
	ErrAuthority = errors.New("agent session authority check failed")
	ErrDiverged  = errors.New("agent journal or CP history diverged")
)

type Journal interface {
	Snapshot(context.Context) (workcodec.JournalHead, error)
	Match(context.Context, *workcodec.HelloResult) error
	Regression(context.Context, *workcodec.HelloResult) (*workcodec.HistoryRegression, error)
	ConfirmCheckpoint(context.Context, *workcodec.HelloResult) error
	ConfirmAck(context.Context, *workcodec.ReceiptAck) error
	Receipt(context.Context, uint64) (*workcodec.Receipt, error)
}

type WorkRunner interface {
	Run(context.Context, *workcodec.SignedEnvelope, *workcodec.Hello, *workcodec.HelloResult, string,
		func(context.Context) (time.Time, error), func(*workcodec.Receipt) error) error
}

// Verify receives a domain-separated input and uses the current CP work-signing key for that key ID.
type Verify func(context.Context, string, []byte, []byte) error

type Client interface {
	Open(context.Context) agentwire.Stream
}

type Session struct {
	Client        Client
	Identity      *workcodec.Hello
	Compatibility workcodec.Compatibility
	Journal       Journal
	Executor      WorkRunner
	Actions       map[work.ActionKind]workcodec.ActionRequirement
	KeyID         string
	Sign          func(context.Context, []byte) ([]byte, error)
	Verify        Verify
	// Reports supplies observations whose proof is filled with the current stream binding.
	Reports            <-chan *workcodec.Observation
	Renewals           <-chan Renewal
	Ready              func(context.Context) error
	RequireWorkLease   bool // A renewal candidate must hold a work lease before taking over.
	ReplayLogs         LogReplay
	ReconnectConnector func(context.Context, *workcodec.SignedEnvelope) error
	VerifyCluster      func(context.Context) error
}

func (s Session) Run(parent context.Context) (err error) {
	if s.Client == nil || s.Identity == nil || s.Journal == nil || s.Executor == nil ||
		s.KeyID == "" || s.Sign == nil || s.Verify == nil {
		return ErrAuthority
	}
	ctx, cancel := context.WithCancel(parent)
	stream := s.Client.Open(ctx)
	defer func() { cancel(); _ = stream.CloseRequest(); _ = stream.CloseResponse() }()
	l := &live{Session: s, stream: stream}
	timeout := time.AfterFunc(handshakeWait, cancel)
	err = l.handshake(ctx)
	timeout.Stop()
	if err != nil {
		if parent.Err() == nil && ctx.Err() != nil && !Refused(err) {
			// The CP answered nothing within the handshake's wait. A refusal
			// that came as the wait ran out still stands.
			return unanswered("handshake-wait")
		}
		return err
	}
	ends := &endRecorder{Stream: stream}
	frames, stopped := receive(ctx, cancel, ends)
	l.frames = frames
	defer func() {
		cancel()
		_ = stream.CloseResponse()
		<-stopped
		if l.logReplay != nil {
			<-l.logReplay
		}
		err = ends.explain(parent, err)
	}()
	if l.writable {
		if err := l.replay(ctx); err != nil {
			return err
		}
		if err := l.firstLease(ctx); err != nil {
			return err
		}
	}
	if err := l.signalReady(ctx); err != nil {
		return err
	}
	if err := l.reportCluster(ctx); err != nil {
		return err
	}
	if err := l.reportInventory(ctx); err != nil {
		return err
	}
	return l.run(ctx)
}

func (l *live) signalReady(ctx context.Context) error {
	if l.RequireWorkLease {
		if !l.writable || !time.Now().Before(l.leaseUntil) {
			return authorityFailure("ready-without-lease")
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, l.leaseUntil)
		defer cancel()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if l.Ready != nil {
		if err := l.Ready(ctx); err != nil {
			return err
		}
	}
	return ctx.Err()
}

type live struct {
	Session
	stream         agentwire.Stream
	hello          *workcodec.Hello
	head           workcodec.JournalHead
	cp             *workcodec.HelloResult
	writable       bool
	time           timeAnchor
	leaseUntil     time.Time
	sequence       atomic.Uint64
	logReplay      <-chan struct{}
	frames         <-chan workcodec.Message
	pending        []workcodec.Message
	reconciled     map[string]uint64
	observations   map[string]uint64
	servingReports map[string]servingReport
}

func receive(ctx context.Context, cancel context.CancelFunc, stream agentwire.Stream) (<-chan workcodec.Message, <-chan struct{}) {
	frames := make(chan workcodec.Message, 32)
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		defer close(frames)
		defer cancel()
		for {
			frame, err := stream.Receive()
			if err != nil {
				if ctx.Err() == nil {
					// The code is a fixed enum: why the CP ended the stream.
					slog.WarnContext(ctx, "agent stream ended", "code", agentwire.StreamEndCode(err))
				}
				return
			}
			select {
			case frames <- frame:
			case <-ctx.Done():
				return
			default:
				// The session does not block the stream behind a slow
				// consumer: it ends, and the next session reconciles.
				slog.WarnContext(ctx, "agent receive buffer full; ending session",
					"frame", string(frame.ProtoReflect().Descriptor().FullName()), "buffered", cap(frames))
				return
			}
		}
	}()
	return frames, stopped
}

func (l *live) run(ctx context.Context) error {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	reports := l.Reports
	renewals := l.Renewals
	for ctx.Err() == nil {
		if err := l.flushPending(ctx); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if err := l.onTick(ctx); err != nil {
				return err
			}
		case frame, open := <-l.frames:
			if !open {
				return io.EOF
			}
			if err := l.handle(ctx, frame); err != nil {
				return err
			}
		case observation, open := <-reports:
			if err := l.handleObservation(ctx, observation, open, &reports); err != nil {
				return err
			}
		case request, open := <-renewals:
			renewals = nil
			if err := l.handleRenewal(ctx, request, open); err != nil {
				return err
			}
		}
	}
	return ctx.Err()
}

func (l *live) onTick(ctx context.Context) error {
	if err := l.renewIfWritable(ctx); err != nil {
		return err
	}
	if err := l.reportCluster(ctx); err != nil {
		return err
	}
	return l.reportInventory(ctx)
}

func (l *live) flushPending(ctx context.Context) error {
	for len(l.pending) != 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		frame := l.pending[0]
		l.pending = l.pending[1:]
		if err := l.handle(ctx, frame); err != nil {
			return err
		}
	}
	return nil
}

func (l *live) handleObservation(ctx context.Context, report *workcodec.Observation, open bool, reports *<-chan *workcodec.Observation) error {
	if !open {
		*reports = nil
		return nil
	}
	return l.observe(ctx, report)
}

func (l *live) renewIfWritable(ctx context.Context) error {
	if !l.writable {
		return nil
	}
	return l.lease(ctx)
}

func (l *live) handle(ctx context.Context, frame workcodec.Message) error {
	switch f := frame.(type) {
	case *workcodec.ProtocolProblem:
		return l.problem(f)
	case *workcodec.ReceiptAck:
		return l.ack(ctx, f)
	case *workcodec.SignedEnvelope:
		return l.execute(ctx, f)
	case *agentwire.DataStreamGrant:
		return l.replayLogs(ctx, f)
	default:
		return agentwire.ErrFrame
	}
}

func (l *live) execute(ctx context.Context, w *workcodec.SignedEnvelope) error {
	received := time.Now()
	action, err := workcodec.InputAction(w.Input)
	if !l.writable || err != nil || !l.Actions[action].Allows(l.hello.AgentVersion, l.cp.Capabilities) ||
		!workcodec.AllowsRestartInput(w, l.cp.Capabilities) || !workcodec.AllowsRouteTransitionInput(w, l.cp.Capabilities) {
		return nil
	}
	if err := l.time.validWork(w, received, received); err != nil {
		return nil
	}
	if !received.Before(l.leaseUntil) {
		return authorityFailure("work-after-lease")
	}
	if err := l.verify(ctx, w, w.KeyId, w.Signature); err != nil {
		return nil
	}
	build := workcodec.IsRunBuild(w)
	admitted := false
	current := func(ctx context.Context) (time.Time, error) {
		if err := l.lease(ctx); err != nil {
			return time.Time{}, err
		}
		if build && admitted {
			return l.leaseUntil, nil
		}
		now := time.Now()
		if err := l.time.validWork(w, received, now); err != nil {
			return time.Time{}, err
		}
		if build {
			admitted = true
			return l.leaseUntil, nil
		}
		latest, _ := l.time.estimate(now)
		workLeft := w.ExpiresAt.AsTime().Sub(latest)
		workWindowLeft := received.Add(w.ExpiresAt.AsTime().Sub(w.IssuedAt.AsTime())).Sub(now)
		return now.Add(min(workLeft, workWindowLeft, l.leaseUntil.Sub(now))), nil
	}
	if sessionID := w.GetInput().GetEnsureTunnelConnector().GetReconnectSessionId(); sessionID != "" {
		return l.reconcileConnector(ctx, w, sessionID, current)
	}
	err = l.Executor.Run(ctx, w, l.hello, l.cp, l.KeyID, current, func(r *workcodec.Receipt) error { return l.publish(ctx, r) })
	if errors.Is(err, workcodec.ErrWorkFenced) || errors.Is(err, workcodec.ErrWorkDenied) {
		return nil
	}
	return err
}

func (l *live) handshake(ctx context.Context) error {
	head, err := l.Journal.Snapshot(ctx)
	if err != nil {
		return err
	}
	l.head = head
	h := workcodec.Clone(l.Identity)
	l.Compatibility.Apply(h)
	if _, ok := l.Executor.(runtime.KubernetesInventoryReader); ok && agentwire.KubernetesInventoryPeer(h) &&
		!slices.Contains(h.Capabilities, agentwire.KubernetesInventoryCapability) {
		h.Capabilities = append(h.Capabilities, agentwire.KubernetesInventoryCapability)
	}
	h.JournalInstance, h.JournalCounter, h.JournalDigest = head.Instance, head.Counter, head.Digest
	h.ClientNonce = make([]byte, 32)
	rand.Read(h.ClientNonce)
	l.hello = h
	sent := time.Now()
	if err := l.stream.Send(h); err != nil && !errors.Is(err, io.EOF) {
		return handshakeEnd(ctx, err)
	}
	// A send that found the stream ended returns io.EOF; the receive returns
	// how the CP ended it.
	frame, err := l.stream.Receive()
	received := time.Now()
	if err != nil {
		return handshakeEnd(ctx, err)
	}
	cp, ok := frame.(*workcodec.HelloResult)
	if !ok {
		return agentwire.ErrFrame
	}
	if err := l.verifyCheckpoint(ctx, cp, sent, received); err != nil {
		return err
	}
	l.cp = cp
	return l.prove(ctx)
}

func (l *live) prove(ctx context.Context) error {
	regression, err := l.Journal.Regression(ctx, l.cp)
	if err != nil {
		return err
	}
	if regression != nil {
		regression.HelloSigningDigest, err = signingDigest(l.cp)
		if err != nil {
			return err
		}
	}
	err = l.Journal.Match(ctx, l.cp)
	if err != nil && !errors.Is(err, workcodec.ErrJournalDiverged) {
		return err
	}
	matched := err == nil
	proof := &workcodec.JournalProof{
		JournalInstance: l.head.Instance, JournalDigest: l.head.Digest, PreviousJournalDigest: l.head.Previous,
		SessionChallenge: l.cp.SessionChallenge, HistoryRegression: regression,
		ReportProof: l.reportProof(l.head.Counter, 0),
	}
	if err := l.sendReport(ctx, proof, proof.ReportProof); err != nil {
		return err
	}
	if regression != nil {
		frame, err := l.stream.Receive()
		if err != nil {
			return handshakeEnd(ctx, err)
		}
		p, ok := frame.(*workcodec.ProtocolProblem)
		if !ok || p.Code != "journal-diverged" {
			return authorityFailure("regression-answer")
		}
		return ErrDiverged
	}
	if err := l.Journal.ConfirmCheckpoint(ctx, l.cp); err != nil {
		return err
	}
	bindingConfirmed := !agentwire.KubernetesInventoryPeer(l.hello) || slices.ContainsFunc(l.cp.Capabilities, agentwire.IsGatewayBindingCapability)
	l.writable = matched && l.time.safe && l.cp.ProtocolVersion != 0 && l.cp.ObservationMode == workcodec.Normal && bindingConfirmed
	return nil
}

func (l *live) confirmCapabilities(cp *workcodec.HelloResult) bool {
	for _, capability := range cp.Capabilities {
		if !slices.Contains(l.hello.Capabilities, capability) {
			return false
		}
	}
	return true
}

func (l *live) problem(p *workcodec.ProtocolProblem) error {
	switch p.Code {
	case "journal-diverged", "observe-only":
		l.writable = false
		l.leaseUntil = time.Time{}
		return nil
	default:
		return agentwire.ErrFrame
	}
}

func (l *live) handleRenewal(ctx context.Context, ask Renewal, open bool) error {
	if !open {
		return nil
	}
	return l.renewCertificate(ctx, ask)
}

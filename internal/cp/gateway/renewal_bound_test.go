package gateway

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

// replayAuthority answers a renewal candidate's replay calls and the session
// close after the scripted delays.
type replayAuthority struct {
	*scriptedAuthority
	confirm func(context.Context) error
	settle  func(context.Context)
}

func (a replayAuthority) ConfirmRenewalReplay(ctx context.Context, _ Peer, _ *agentwire.HelloResult, _ *agentwire.JournalProof) error {
	return a.confirm(ctx)
}

func (a replayAuthority) ClearRenewalReplay(ctx context.Context, _ Peer, _ string) error {
	a.settle(ctx)
	return ctx.Err()
}

func (a replayAuthority) CloseSession(ctx context.Context, _ Peer, _ string) error {
	a.settle(ctx)
	return ctx.Err()
}

// Followup reverify M4: a renewal candidate's session end clears its replay
// before the session close. The two shared nothing, so with both slow the
// end of a heartbeat's session left the gateway 2*closeTimeout after its
// frame bound, past agentwire.FrameAnswerBound and the node's wait. They now
// share closeTimeout.
func TestRenewalSessionEndFitsTheCloseTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		authority := replayAuthority{scriptedAuthority: &scriptedAuthority{}, settle: func(ctx context.Context) { <-ctx.Done() }}
		g := &Gateway{Authority: authority}
		conn := &connection{peer: testPeer()}
		l := live{peer: conn.peer, connection: conn, checkpoint: &agentwire.HelloResult{SessionId: "00000000-0000-4000-8000-000000000005"}}
		started := time.Now()
		g.clearRenewalReplay(t.Context(), l)
		g.finishConnection(t.Context(), conn, l.checkpoint.SessionId)
		if ended := time.Since(started); ended > closeTimeout {
			t.Fatalf("the session's end took %v, past closeTimeout %v", ended, closeTimeout)
		}
		if frameBound(&agentwire.Heartbeat{})+closeTimeout > agentwire.FrameAnswerBound {
			t.Fatal("a renewal heartbeat's end does not fit the node's wait")
		}
	})
}

// Followup reverify M4: the first receipt a renewal candidate replays waits
// for the signer to approve the replay. That approval came before the
// receipt's frame bound began, so a slow approval and a slow receipt ended
// the session after the node gave up on the ack. The approval now counts
// against the bound.
func TestRenewalReplayApprovalCountsAgainstTheReceiptBound(t *testing.T) {
	peer := testPeer()
	cp := &agentwire.HelloResult{SessionId: "00000000-0000-4000-8000-000000000005"}
	synctest.Test(t, func(t *testing.T) {
		scripted := &scriptedAuthority{check: func(ctx context.Context) error {
			time.Sleep(checkTimeout - time.Millisecond)
			return ctx.Err()
		}}
		scripted.await = func(ctx context.Context) (*agentwire.ReceiptAck, error) {
			<-ctx.Done()
			return nil, cpipc.ErrUnavailable
		}
		authority := replayAuthority{scriptedAuthority: scripted, settle: func(context.Context) {},
			confirm: func(context.Context) error { time.Sleep(checkTimeout - time.Millisecond); return nil }}
		g := &Gateway{Authority: authority, Inbox: slowInbox{}}
		l := live{peer: peer, hello: peer.Identity, checkpoint: cp, renewalProof: &agentwire.JournalProof{}}
		s, wire := testStream()
		started := time.Now()
		err := g.relayRenewalInput(t.Context(), s, l, &relayState{}, receiptFixture(peer, cp.SessionId))
		answered := time.Since(started) + closeTimeout
		if !agentwire.IsUnavailable(err) || len(wire.out) != 0 {
			t.Fatalf("replayed receipt ended code=%s with %d frames sent", agentwire.StreamEndCode(err), len(wire.out))
		}
		if answered > agentwire.ReceiptAnswerBound {
			t.Fatalf("node hears the end %v after its receipt, past the gateway's bound %v", answered, agentwire.ReceiptAnswerBound)
		}
	})
}

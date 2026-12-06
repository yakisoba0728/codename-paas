package session

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/codename-dev/codename/internal/transport/agentwire"
)

// R4 (final reverify, high 1): the gateway ends a receipt's session as
// unavailable up to agentwire.ReceiptAnswerBound after reading the receipt,
// later than the node's old 12 s ack wait. The node still waits for that end
// and connects again, instead of giving up first with a refusal-like
// authority:ack-wait that stops its reconnects.
func TestReceiptWaitOutlastsTheGatewayUnavailableEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, base, _, _, _ := fakeSession()
		p := &endingPipe{pipe: base, end: make(chan error, 1)}
		s.Client = p
		cp, result, _ := startTest(t, s, base)
		base.recv <- cp
		receiveTest(t, base.out) // journal proof
		receiveTest(t, base.out) // the replayed receipt waits for its ack
		sent := time.Now()
		time.Sleep(agentwire.ReceiptAnswerBound)
		synctest.Wait()
		select {
		case err := <-result:
			t.Fatalf("node gave up %v after the receipt, before the gateway's bound %v: %s",
				time.Since(sent), agentwire.ReceiptAnswerBound, FailureReason(err))
		default:
		}
		p.end <- agentwire.Unavailable()
		err := <-result
		if !Transient(err) || FailureReason(err) != "stream-ended:unavailable" {
			t.Fatalf("session end %v: transient=%v reason=%q", err, Transient(err), FailureReason(err))
		}
	})
}

// A receipt the CP leaves unanswered past the node's whole wait (a frame
// queued behind another one, a stalled transport) ends the session as one
// the CP decided nothing about: the node connects again.
func TestUnansweredReceiptEndsTheSessionAsTransient(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, p, _, _, _ := fakeSession()
		cp, result, _ := startTest(t, s, p)
		p.recv <- cp
		receiveTest(t, p.out) // journal proof
		receiveTest(t, p.out) // the replayed receipt
		sent := time.Now()
		err := <-result
		if waited := time.Since(sent); waited != agentwire.ReceiptAnswerWait {
			t.Fatalf("node waited %v for the ack, want %v", waited, agentwire.ReceiptAnswerWait)
		}
		if !Transient(err) || FailureReason(err) != "unanswered:ack-wait" {
			t.Fatalf("session end %v: transient=%v reason=%q", err, Transient(err), FailureReason(err))
		}
	})
}

// R4 (final reverify, high 2): when the signer is still down as the node
// connects again, the gateway ends the new stream during the handshake. An
// unavailable end there is transient like one after the handshake, so the
// reconnect backoff goes on; a refusal still stops the node.
func TestHandshakeEndKeepsTheCPCode(t *testing.T) {
	for _, c := range []struct {
		name      string
		end       error
		transient bool
		reason    string
	}{
		{"unavailable", agentwire.Unavailable(), true, "stream-ended:unavailable"},
		{"refused", agentwire.Denied(), false, "stream-ended:permission_denied"},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, base, _, _, _ := fakeSession()
			p := &endingPipe{pipe: base, end: make(chan error, 1)}
			s.Client = p
			_, result, _ := startTest(t, s, base) // the hello was sent
			p.end <- c.end
			err := receiveTest(t, result)
			if Transient(err) != c.transient || FailureReason(err) != c.reason {
				t.Fatalf("handshake end %v: transient=%v reason=%q", err, Transient(err), FailureReason(err))
			}
		})
	}
}

// The node waits longer than the gateway answers, for every frame it waits on.
func TestNodeAnswerWaitsOutlastTheGatewayBounds(t *testing.T) {
	if agentwire.ReceiptAnswerWait <= agentwire.ReceiptAnswerBound || agentwire.FrameAnswerWait <= agentwire.FrameAnswerBound ||
		agentwire.ReceiptAnswerBound <= agentwire.ReceiptAckWait {
		t.Fatal("a node wait does not outlast the gateway's answer bound")
	}
	if Transient(unanswered("ack-wait")) != true || FailureReason(unanswered("lease-wait")) != "unanswered:lease-wait" {
		t.Fatal("an unanswered frame is not a transient end with its label")
	}
}

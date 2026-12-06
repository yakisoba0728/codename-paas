package session

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/codename-dev/codename/internal/transport/agentwire"
)

// A stream that ends by a transport failure (a reset, an EOF, a closed
// connection) decided nothing about the node, so the node connects again
// like after an unavailable end. A refusal and a TLS trust failure (the
// gateway's certificate does not verify, or the gateway refuses the node's
// certificate with a remote alert) still stop it (final reverify follow-up).
func TestTransportEndsAreTransientButTrustFailuresAreNot(t *testing.T) {
	reset := errors.New("http2: stream reset by peer")
	alert := &net.OpError{Op: "remote error", Net: "tcp", Err: errors.New("tls: bad certificate")}
	for _, c := range []struct {
		end       error
		transient bool
	}{
		{agentwire.Unavailable(), true},
		{io.EOF, true},
		{reset, true},
		{fmt.Errorf("read: %w", io.ErrUnexpectedEOF), true},
		{agentwire.Denied(), false},
		{fmt.Errorf("dial: %w", &tls.CertificateVerificationError{Err: errors.New("unknown authority")}), false},
		{fmt.Errorf("handshake: %w", alert), false},
		{fmt.Errorf("quic: %w", tls.AlertError(42)), false},
	} {
		if got := Transient(EndedByStream(c.end)); got != c.transient {
			t.Errorf("stream ended with %v: transient=%v, want %v", c.end, got, c.transient)
		}
	}
	if Transient(io.EOF) || Transient(errors.New("journal closed")) || Transient(ErrDiverged) || Transient(authorityFailure("ack-scope")) {
		t.Fatal("a failure the node found itself read as transient")
	}
}

// The stream closing (EOF) or resetting while the node waits for an ack
// ends the session as a stream end the node reconnects after, not as a bare
// close or cancellation that stopped it.
func TestSessionReconnectsAfterATransportEnd(t *testing.T) {
	for _, end := range []error{io.EOF, errors.New("http2: stream reset by peer")} {
		s, base, _, _, _ := fakeSession()
		p := &endingPipe{pipe: base, end: make(chan error, 1)}
		s.Client = p
		cp, result, _ := startTest(t, s, base)
		base.recv <- cp
		receiveTest(t, base.out) // journal proof
		receiveTest(t, base.out) // the replayed receipt waits for its ack
		p.end <- end
		if err := receiveTest(t, result); !Transient(err) {
			t.Fatalf("session ended by %v: %v (%s) is not transient", end, err, FailureReason(err))
		}
	}
}

// A handshake whose stream fails in transport, or that the CP leaves
// unanswered past the handshake's wait, ends transient; a TLS refusal of the
// node's certificate does not.
func TestHandshakeTransportEnds(t *testing.T) {
	for _, c := range []struct {
		end       error
		transient bool
	}{
		{errors.New("read tcp: connection reset by peer"), true},
		{io.EOF, true},
		{&net.OpError{Op: "remote error", Err: errors.New("tls: expired certificate")}, false},
	} {
		s, base, _, _, _ := fakeSession()
		p := &endingPipe{pipe: base, end: make(chan error, 1)}
		s.Client = p
		_, result, _ := startTest(t, s, base)
		p.end <- c.end
		if err := receiveTest(t, result); Transient(err) != c.transient {
			t.Fatalf("handshake ended by %v: %v transient=%v", c.end, err, Transient(err))
		}
	}
	synctest.Test(t, func(t *testing.T) {
		s, p, _, _, _ := fakeSession()
		_, result, _ := startTest(t, s, p)
		started := time.Now()
		err := <-result
		if !Transient(err) || FailureReason(err) != "unanswered:handshake-wait" || time.Since(started) > handshakeWait {
			t.Fatalf("unanswered handshake ended %v (%s) after %v", err, FailureReason(err), time.Since(started))
		}
	})
}

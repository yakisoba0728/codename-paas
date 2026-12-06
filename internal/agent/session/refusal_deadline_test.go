package session

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/workcodec"
)

// refusedAtDeadline answers the hello with a refusal that arrives as the
// node's handshake wait runs out.
type refusedAtDeadline struct{ *pipe }

func (p *refusedAtDeadline) Open(ctx context.Context) agentwire.Stream {
	p.pipe.Open(ctx)
	return p
}

func (p *refusedAtDeadline) Receive() (workcodec.Message, error) {
	<-p.ctx.Done()
	return nil, agentwire.Denied()
}

// Followup reverify M4: a refusal the CP sent as the handshake wait ran out
// stands. The node read its own canceled wait first and called the session
// unanswered, so it connected again after a permission_denied.
func TestHandshakeRefusalAtTheWaitStillStops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, base, _, _, _ := fakeSession()
		s.Client = &refusedAtDeadline{pipe: base}
		started := time.Now()
		_, result, _ := startTest(t, s, base)
		err := <-result
		if Transient(err) || !Refused(err) || FailureReason(err) != "stream-ended:permission_denied" {
			t.Fatalf("refusal at the handshake wait ended %v: transient=%v refused=%v reason=%q",
				err, Transient(err), Refused(err), FailureReason(err))
		}
		if waited := time.Since(started); waited != handshakeWait {
			t.Fatalf("refusal came after %v, want the handshake wait %v", waited, handshakeWait)
		}
	})
}

// Followup reverify M4: the gateway refusing the node's certificate during
// the TLS handshake (a remote alert) is a decision like permission_denied, so
// a renewal candidate stops on it instead of connecting again.
func TestTLSRefusalIsARefusal(t *testing.T) {
	for _, err := range []error{
		EndedByStream(tls.AlertError(42)),
		EndedByStream(&net.OpError{Op: "remote error", Err: tls.AlertError(46)}),
		EndedByStream(&tls.CertificateVerificationError{}),
		EndedByStream(agentwire.Denied()),
	} {
		if !Refused(err) || Transient(err) {
			t.Errorf("%v: refused=%v transient=%v", err, Refused(err), Transient(err))
		}
	}
	if Refused(EndedByStream(agentwire.Unavailable())) {
		t.Error("an unavailable end is a refusal")
	}
}

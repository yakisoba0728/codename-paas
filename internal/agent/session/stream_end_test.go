package session

import (
	"context"
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/workcodec"
)

// endingPipe ends its receive with the error the CP ended the stream with.
type endingPipe struct {
	*pipe
	end chan error
}

func (p *endingPipe) Open(ctx context.Context) agentwire.Stream {
	p.pipe.Open(ctx)
	return p
}

func (p *endingPipe) Receive() (workcodec.Message, error) {
	select {
	case err := <-p.end:
		return nil, err
	default:
	}
	select {
	case m := <-p.recv:
		return m, nil
	case err := <-p.end:
		return nil, err
	case <-p.ctx.Done():
		return nil, p.ctx.Err()
	}
}

// R4: the CP ends the stream while the node waits for a receipt's ack. The
// session returns how the CP ended it, so the node reconnects after an
// unavailable end and still stops after a refusal, instead of reporting a
// bare cancellation either way.
func TestSessionReturnsHowTheCPEndedTheStream(t *testing.T) {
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
			cp, result, _ := startTest(t, s, base)
			base.recv <- cp
			receiveTest(t, base.out) // journal proof
			receiveTest(t, base.out) // the replayed receipt waits for its ack
			p.end <- c.end
			err := receiveTest(t, result)
			if Transient(err) != c.transient || FailureReason(err) != c.reason {
				t.Fatalf("session end %v: transient=%v reason=%q", err, Transient(err), FailureReason(err))
			}
		})
	}
	if Transient(context.Canceled) || Transient(agentwire.Unavailable()) || Transient(authorityFailure("ack-wait")) {
		t.Fatal("a failure the CP did not end the stream with read as transient")
	}
	if !errors.Is(EndedByStream(agentwire.Unavailable()), agentwire.ErrFrame) {
		t.Fatal("a stream end lost its cause")
	}
}

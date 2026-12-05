package session

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/workcodec"
)

// floodStream delivers frames faster than the session consumes them.
type floodStream struct{}

func (floodStream) Receive() (workcodec.Message, error) { return &workcodec.ReceiptAck{}, nil }
func (floodStream) Send(workcodec.Message) error        { return nil }
func (floodStream) CloseRequest() error                 { return nil }
func (floodStream) CloseResponse() error                { return nil }

// A full receive buffer ends the session with a warning that names the frame,
// so an operator can tell this cut from a lost stream.
func TestReceiveBufferOverflowWarns(t *testing.T) {
	logs := &bytes.Buffer{}
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	frames, stopped := receive(ctx, cancel, floodStream{})
	<-stopped
	if ctx.Err() == nil {
		t.Fatal("an overflowing receive did not end the session")
	}
	buffered := 0
	for range frames {
		buffered++
	}
	out := logs.String()
	if buffered != 32 || !strings.Contains(out, "agent receive buffer full; ending session") ||
		!strings.Contains(out, "ReceiptAck") {
		t.Fatalf("an overflow after %d frames logged %q", buffered, out)
	}
}

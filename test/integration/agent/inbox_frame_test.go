package agent_test

import (
	"bytes"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/cp/gateway"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/workcodec"
)

// lockedBuffer collects the gateway's log lines from its handler goroutines.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// R-2 (wave3 residuals): a receipt larger than the receipt inbox holds, yet
// within the 1 MiB wire, crosses the real gateway inbox and ends the session
// as a refusal with the fixed reason inbox-frame-too-large. The node does not
// connect again to resend it, and the inbox never queues it.
func TestOversizedReceiptEndsTheSessionAsFrameTooLarge(t *testing.T) {
	logs := &lockedBuffer{}
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	installation, err := work.ParseID(identity().InstallationId)
	must(t, err)
	v := compatibility("0.1.0", 1)
	f := newFixtureInbox(t, v, func(c *control) gateway.ReceiptInbox { return bootstrap.GatewayInbox(installation, c) })
	// About 42 bytes per observation: 7000 of them pass 256 KiB, not 1 MiB.
	f.engine.connectors = 7000
	_, done := f.start(t, v)
	wait(t, f.control.opened)
	f.control.work <- envelope(t, f.control, 20, 1, 1)
	wantPhase(t, f.control, workcodec.Accepted)
	err = wait(t, done)
	if !agentwire.IsDenied(err) {
		t.Fatalf("the session with an oversized receipt ended with %v, want a refusal", err)
	}
	line := logs.String()
	if !strings.Contains(line, "reason=inbox-frame-too-large") || !strings.Contains(line, "inbox_failure=frame-too-large") {
		t.Fatalf("the gateway did not end the session as inbox-frame-too-large: %q", line)
	}
	select {
	case r := <-f.control.commits:
		t.Fatalf("the oversized receipt was queued: %s", r.ReceiptPhase)
	default:
	}
}

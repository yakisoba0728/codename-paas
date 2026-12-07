package gateway

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

type failingInbox struct{ err error }

func (i failingInbox) Insert(context.Context, Scope, []byte) error { return i.err }

func captureWarnings(t *testing.T) *bytes.Buffer {
	t.Helper()
	var out bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&out, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return &out
}

// N7 and N8: a frame the gateway queues in the receipt inbox (a receipt or a
// workload report) ends the session by why the insert failed. The inbox's
// refusal (an installation the gateway does not serve) stays a refusal; a
// failure without a decision, such as a store error, ends the session as
// unavailable so the node connects again. Each end carries a named reason,
// and the gateway logs the failure's fixed cause, never the raw error.
func TestInboxInsertFailureEndsTheSessionByCause(t *testing.T) {
	peer := testPeer()
	cp := &agentwire.HelloResult{SessionId: "00000000-0000-4000-8000-000000000005"}
	l := live{peer: peer, hello: peer.Identity, checkpoint: cp}
	for _, c := range []struct {
		name   string
		err    error
		code   string
		reason string
		cause  string
	}{
		{"installation mismatch", cpipc.ErrDenied, "permission_denied", reasonInboxDenied, "inbox_failure=denied"},
		{"wrapped refusal", fmt.Errorf("insert: %w", cpipc.ErrDenied), "permission_denied", reasonInboxDenied, "inbox_failure=denied"},
		{"store failure", errors.New("pq: connection reset password=token"), "unavailable", reasonInboxUnavailable, "inbox_failure=store"},
		{"deadline", fmt.Errorf("insert: %w", context.DeadlineExceeded), "unavailable", reasonInboxUnavailable, "inbox_failure=deadline"},
		{"frame too large", fmt.Errorf("insert: %w", ErrInboxFrameTooLarge), "permission_denied", reasonInboxFrameTooLarge, "inbox_failure=frame-too-large"},
		{"store misconfigured", fmt.Errorf("insert: %w", ErrInboxConfig), "unavailable", reasonInboxUnavailable, "inbox_failure=config"},
	} {
		t.Run(c.name, func(t *testing.T) {
			for frame, send := range map[string]func(*Gateway) error{
				"receipt": func(g *Gateway) error {
					s, _ := testStream()
					return g.receipt(t.Context(), s, l, receiptFixture(peer, cp.SessionId))
				},
				"workload-evidence": func(g *Gateway) error {
					return g.queueReport(t.Context(), l, "workload-evidence", []byte("report"))
				},
			} {
				logs := captureWarnings(t)
				err := send(&Gateway{Authority: &gatewayAuthority{}, Inbox: failingInbox{c.err}})
				if agentwire.StreamEndCode(err) != c.code || endReason(err) != c.reason {
					t.Errorf("%s insert failing with %v ended code=%s reason=%s, want %s/%s",
						frame, c.err, agentwire.StreamEndCode(err), endReason(err), c.code, c.reason)
				}
				line := logs.String()
				if !strings.Contains(line, c.cause) || !strings.Contains(line, "frame="+frame) || strings.Contains(line, "token") {
					t.Errorf("%s insert failure logged %q, want its cause %s and no raw error", frame, line, c.cause)
				}
			}
		})
	}
}

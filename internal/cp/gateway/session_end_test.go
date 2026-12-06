package gateway

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

type failingQuarantine struct {
	quarantineFixture
	err error
}

func (q *failingQuarantine) ActiveQuarantine(ctx context.Context, ref ports.IdentityQuarantineRef) (ports.IdentityQuarantine, bool, error) {
	if q.err != nil {
		return ports.IdentityQuarantine{}, false, q.err
	}
	return q.quarantineFixture.ActiveQuarantine(ctx, ref)
}

// R4: a refused session check names why with a fixed label, and the session
// end warning prints it without the raw error.
func TestSessionCheckNamesWhyItRefused(t *testing.T) {
	secret := errors.New("dial unix /run/signer.sock: token=abc")
	expired := testPeer()
	expired.ExpiresAt = time.Now().Add(-time.Minute)
	quarantined := &failingQuarantine{quarantineFixture: quarantineFixture{
		incident: ports.IdentityQuarantine{Ref: quarantineRef(testPeer()), DetectedAt: time.Now()},
	}}
	for _, c := range []struct {
		name   string
		g      *Gateway
		peer   Peer
		reason string
	}{
		{"certificate expired", &Gateway{Authority: &gatewayAuthority{}}, expired, reasonCertExpired},
		{"signer refused", &Gateway{Authority: &gatewayAuthority{err: cpipc.ErrDenied}}, testPeer(), reasonAuthorityDenied},
		{"signer refused over the wire", &Gateway{Authority: &gatewayAuthority{err: agentwire.Denied()}}, testPeer(), reasonAuthorityDenied},
		{"quarantine active", &Gateway{Authority: &gatewayAuthority{}, Quarantine: quarantined}, testPeer(), reasonQuarantineActive},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := c.g.check(t.Context(), c.peer, "")
			if endReason(err) != c.reason || !agentwire.IsDenied(err) {
				t.Fatalf("check = %v (reason %q), want a refusal labelled %q", err, endReason(err), c.reason)
			}
		})
	}
	peer := testPeer()
	l := live{peer: peer, hello: peer.Identity, checkpoint: &agentwire.HelloResult{SessionId: "00000000-0000-4000-8000-000000000005"}}
	s, _ := testStream()
	forged := &agentwire.Receipt{AgentId: peer.Identity.AgentId, TargetId: peer.Identity.TargetId, EnrollmentGeneration: 1, TrustGeneration: 1,
		ReportProof: &agentwire.ReportProof{AgentId: peer.Identity.AgentId, SessionId: "00000000-0000-4000-8000-000000000009"}}
	g := &Gateway{Authority: &gatewayAuthority{}, Inbox: &receiptInbox{}}
	if err := g.receipt(t.Context(), s, l, forged); endReason(err) != reasonReceiptMismatch || !agentwire.IsDenied(err) {
		t.Fatalf("receipt of another session = %v (reason %q)", err, endReason(err))
	}

	var out bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&out, nil)))
	defer slog.SetDefault(previous)
	stage, err := "input:Receipt", ended(reasonAuthorityDenied, agentwire.Denied())
	logRelayEnd(t.Context(), l, &stage, &err)
	if line := out.String(); !strings.Contains(line, "code=permission_denied reason=authority-denied") || strings.Contains(line, "token") {
		t.Fatalf("session end warning %q", line)
	}
	if strings.Contains(endReason(ended(reasonAuthorityUnavailable, secret)), "token") || endReason(secret) != "none" {
		t.Fatal("a session end label carried runtime data")
	}
}

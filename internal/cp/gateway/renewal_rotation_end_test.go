package gateway

import (
	"context"
	"testing"

	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

type failingRenewal struct{ err error }

func (r failingRenewal) Renew(context.Context, Peer, *agentwire.CertificateRenewal) (*agentwire.CertificateResult, error) {
	return nil, r.err
}

type failingRotation struct{ err error }

func (r failingRotation) BeginRotation(context.Context, Peer, string, *agentwire.SealingKeyRotationRequest) (*agentwire.SealingKeyChallenge, error) {
	return nil, r.err
}

func (r failingRotation) FinishRotation(context.Context, Peer, string, *agentwire.SealingKeyRotation) (*agentwire.SealingKeyRotationResult, error) {
	return nil, r.err
}

// A certificate renewal or a sealing key rotation whose signer call reached
// no decision ends the session as unavailable, so the node reconnects and
// asks again; only a refusal the signer decided ends it as permission_denied
// (final reverify follow-up).
func TestRenewalAndRotationEndUndecidedCallsAsUnavailable(t *testing.T) {
	peer := testPeer()
	cp := &agentwire.HelloResult{SessionId: "00000000-0000-4000-8000-000000000005"}
	l := live{peer: peer, hello: peer.Identity, checkpoint: cp, mode: agentwire.Normal}
	for _, c := range []struct {
		err    error
		code   string
		reason string
	}{
		{cpipc.ErrUnavailable, "unavailable", reasonAuthorityUnavailable},
		{context.DeadlineExceeded, "unavailable", reasonAuthorityUnavailable},
		{cpipc.ErrDenied, "permission_denied", reasonAuthorityDenied},
	} {
		g := &Gateway{Authority: &scriptedAuthority{}, Renewal: failingRenewal{c.err}, Rotation: failingRotation{c.err}}
		var sequence uint64
		for name, frame := range map[string]agentwire.Message{
			"renewal":        &agentwire.CertificateRenewal{},
			"rotation begin": &agentwire.SealingKeyRotationRequest{},
			"rotation end":   &agentwire.SealingKeyRotation{},
		} {
			s, wire := testStream()
			err := g.handle(t.Context(), s, l, frame, &sequence)
			if agentwire.StreamEndCode(err) != c.code || endReason(err) != c.reason || len(wire.out) != 0 {
				t.Errorf("%s failing with %v ended code=%s reason=%s with %d frames sent",
					name, c.err, agentwire.StreamEndCode(err), endReason(err), len(wire.out))
			}
		}
	}
}

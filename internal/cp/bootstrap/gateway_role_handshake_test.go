package bootstrap

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/codename-dev/codename/internal/cp/gateway"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

const roleSession = "00000000-0000-4000-8000-000000000005"

// undecidedSignerCall is how the gateway reads a signer call that reached no decision:
// it ends the session as unavailable, so the node connects again.
func undecidedSignerCall(err error) bool {
	return errors.Is(err, cpipc.ErrUnavailable) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, context.Canceled) || agentwire.IsUnavailable(err)
}

func roleHandshake(t *testing.T, authority gateway.Authority) (checkpoint, confirm error) {
	t.Helper()
	peer := gateway.Peer{Leaf: []byte("leaf")}
	_, checkpoint = authority.Checkpoint(t.Context(), peer, &agentwire.Hello{}, 1, nil)
	_, confirm = authority.Confirm(t.Context(), peer, &agentwire.HelloResult{SessionId: roleSession, ProtocolVersion: 1}, &agentwire.JournalProof{})
	return checkpoint, confirm
}

// N5: the gateway role configured by CODENAME_GATEWAY_SIGNER_SOCKET sends
// the handshake to the signer over IPC. While the signer restarts its socket
// is gone; the checkpoint and the confirmation reach no decision and must
// keep the node reconnecting, as the standard gateway does, not refuse it.
func TestGatewayRoleHandshakeKeepsAnUnreachableSignerUndecided(t *testing.T) {
	endpoint := cpipc.Endpoint{Path: filepath.Join(t.TempDir(), "signer.sock"), PeerUID: uint32(os.Geteuid()) + 1}
	deps, err := NewGatewaySessionDependencies(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint, confirm := roleHandshake(t, deps.Authority)
	for step, err := range map[string]error{"checkpoint": checkpoint, "confirmation": confirm} {
		if agentwire.IsDenied(err) || !undecidedSignerCall(err) {
			t.Errorf("%s with the signer down ended %s (%v); the node would stop reconnecting", step, agentwire.StreamEndCode(err), err)
		}
	}
}

// The role's handshake reads the signer's answers as the standard gateway
// does: a refusal stays one, a call without a decision stays undecided, and
// an answer it cannot read is undecided too.
func TestGatewayRoleHandshakeTellsRefusalsApart(t *testing.T) {
	for _, c := range []struct {
		name   string
		err    error
		result cpipc.GatewaySessionResult
		denied bool
	}{
		{"refused", cpipc.ErrDenied, cpipc.GatewaySessionResult{}, true},
		{"signer down", cpipc.ErrUnavailable, cpipc.GatewaySessionResult{}, false},
		{"store failure", errors.Join(cpipc.ErrUnavailable, errors.New("pq: connection reset")), cpipc.GatewaySessionResult{}, false},
		{"deadline", context.DeadlineExceeded, cpipc.GatewaySessionResult{}, false},
		{"unreadable answer", nil, cpipc.GatewaySessionResult{Frame: []byte{0xff}}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			client := gatewaySessionClient{func(context.Context, cpipc.GatewaySessionRequest) (cpipc.GatewaySessionResult, error) {
				return c.result, c.err
			}}
			checkpoint, confirm := roleHandshake(t, client)
			for step, err := range map[string]error{"checkpoint": checkpoint, "confirmation": confirm} {
				if err == nil {
					t.Fatalf("%s passed", step)
				}
				if denied := agentwire.IsDenied(err) || errors.Is(err, cpipc.ErrDenied); denied != c.denied || !c.denied && !undecidedSignerCall(err) {
					t.Errorf("%s ended %s (%v), want denied=%v", step, agentwire.StreamEndCode(err), err, c.denied)
				}
			}
		})
	}
	// A checkpoint for another protocol version is the signer's answer, and
	// stays a refusal.
	client := gatewaySessionClient{func(context.Context, cpipc.GatewaySessionRequest) (cpipc.GatewaySessionResult, error) {
		frame, err := agentwire.Encode(&agentwire.HelloResult{ProtocolVersion: 2})
		return cpipc.GatewaySessionResult{Frame: frame}, err
	}}
	if _, err := client.Checkpoint(t.Context(), gateway.Peer{}, &agentwire.Hello{}, 1, nil); !agentwire.IsDenied(err) {
		t.Fatalf("a checkpoint for another protocol ended %v", err)
	}
}

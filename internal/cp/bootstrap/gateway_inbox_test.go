package bootstrap

import (
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/gateway"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

// The node's wire takes frames up to 1 MiB, but the receipt inbox holds at
// most postgres.MaxReceiptFrame bytes. A frame the inbox can never hold is
// the inbox's refusal, so the gateway ends the session as denied rather than
// unavailable, and the node does not reconnect to send the same frame again.
func TestGatewayInboxRefusesAFrameItCanNeverHold(t *testing.T) {
	installation, err := work.ParseID("00000000-0000-4000-8000-000000000001")
	if err != nil {
		t.Fatal(err)
	}
	inbox := gatewayInbox{store: &postgres.Store{}, installation: installation}
	scope := gateway.Scope{Installation: installation.String(), Organization: "00000000-0000-4000-8000-000000000002"}
	if err := inbox.Insert(t.Context(), scope, []byte{}); !errors.Is(err, cpipc.ErrDenied) {
		t.Errorf("empty frame: Insert = %v, want the inbox's refusal %v", err, cpipc.ErrDenied)
	}
	if err := inbox.Insert(t.Context(), scope, make([]byte, postgres.MaxReceiptFrame+1)); !errors.Is(err, gateway.ErrInboxFrameTooLarge) {
		t.Errorf("oversized frame: Insert = %v, want %v", err, gateway.ErrInboxFrameTooLarge)
	}
}

// R-2: a store that is not the gateway's (here a store with no role) is a CP
// configuration fault, not the node's: the inbox reports it as such, so the
// gateway ends the session as unavailable with the fixed cause "config".
func TestGatewayInboxReportsAStoreOfAnotherRoleAsConfiguration(t *testing.T) {
	installation, err := work.ParseID("00000000-0000-4000-8000-000000000001")
	if err != nil {
		t.Fatal(err)
	}
	inbox := gatewayInbox{store: &postgres.Store{}, installation: installation}
	scope := gateway.Scope{Installation: installation.String(), Organization: "00000000-0000-4000-8000-000000000002"}
	if err := inbox.Insert(t.Context(), scope, []byte("frame")); !errors.Is(err, gateway.ErrInboxConfig) || errors.Is(err, cpipc.ErrDenied) {
		t.Fatalf("Insert into a store of another role = %v, want %v", err, gateway.ErrInboxConfig)
	}
}

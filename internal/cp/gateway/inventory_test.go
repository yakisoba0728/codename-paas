package gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/workcodec"
)

type inventoryAuthority struct{ Authority }

func (inventoryAuthority) Check(context.Context, Peer) error { return nil }

type inventoryInbox func(context.Context, Scope, []byte) error

func (f inventoryInbox) Insert(ctx context.Context, scope Scope, frame []byte) error {
	return f(ctx, scope, frame)
}

func TestGatewayAcceptsOnlyBoundInventory(t *testing.T) {
	const agent = "00000000-0000-4000-8000-000000000001"
	const target = "00000000-0000-4000-8000-000000000002"
	hello := &agentwire.Hello{AgentId: agent, TargetId: target, EnrollmentGeneration: 2, TrustGeneration: 3,
		TargetKind: agentv1.TargetKind_TARGET_KIND_CLUSTER, Roles: []agentv1.AgentRole{agentv1.AgentRole_AGENT_ROLE_CLUSTER_CONNECTOR}}
	cp := &agentwire.HelloResult{SessionId: "session", SessionChallenge: make([]byte, 32),
		Capabilities: []string{agentwire.KubernetesInventoryCapability}}
	session := live{hello: hello, peer: Peer{Identity: hello, ExpiresAt: time.Now().Add(time.Minute)}, checkpoint: cp}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s := stream{transport: peerTransport{cert: &x509.Certificate{PublicKey: public, SerialNumber: big.NewInt(17)}}}
	received := 0
	g := Gateway{Authority: inventoryAuthority{}, Inbox: inventoryInbox(func(_ context.Context, scope Scope, frame []byte) error {
		serial, _, ok := agentwire.ReadInventoryInboxFrame(frame)
		if !ok || len(serial) != 1 || serial[0] != 17 || scope.Agent != agent {
			t.Fatalf("unexpected inbox frame or scope: %v", scope)
		}
		received++
		return nil
	})}
	report := agentwire.InventoryObservation(hello, time.Now(), nil)
	report.Sequence, report.ObservedGeneration = 1, 1
	report.ReportProof = &agentv1.ReportProof{SessionId: cp.SessionId, AgentId: agent, KeyId: "node",
		ReportSequence: 1, SessionChallenge: make([]byte, 32)}
	if err := signInventoryFixture(report, private); err != nil {
		t.Fatal(err)
	}
	if err := g.inventory(t.Context(), s, session, report); err != nil {
		t.Fatal(err)
	}
	report.ReportProof.SessionChallenge[0] = 1
	if err := signInventoryFixture(report, private); err != nil {
		t.Fatal(err)
	}
	if err := g.inventory(t.Context(), s, session, report); err == nil || received != 1 {
		t.Fatalf("incorrect challenge accepted: err = %v, inbox entries = %d", err, received)
	}
}

func signInventoryFixture(report *agentwire.Observation, key ed25519.PrivateKey) error {
	input, err := workcodec.SigningInput(report)
	if err == nil {
		report.ReportProof.Signature = ed25519.Sign(key, input)
	}
	return err
}

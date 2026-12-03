package session

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/workcodec"
)

type inventoryRunner struct{ runner }

func (inventoryRunner) KubernetesNodes(_ context.Context) ([]runtime.KubernetesNode, error) {
	return []runtime.KubernetesNode{{Name: "node-a", Ready: true, Allocatable: map[string]string{"cpu": "2"}}}, nil
}

func TestConnectorReportsSignedInventory(t *testing.T) {
	s, p, j, runner, _ := fakeSession()
	j.counter = 0
	s.Executor = inventoryRunner{runner}
	s.Identity.TargetId = reportID
	s.Identity.TargetKind = agentwire.ClusterTarget
	s.Identity.Roles = []agentwire.AgentRole{agentwire.ClusterConnector}
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s.Sign = func(_ context.Context, input []byte) ([]byte, error) { return ed25519.Sign(key, input), nil }

	cp, result, cancel := startTest(t, s, p)
	cp.ObservationMode = agentwire.ObserveOnly
	cp.ServerTime = workcodec.Timestamp(cp.ServerTime.AsTime().Add(-20 * time.Second))
	cp.CheckpointProof.ExpiresAt = workcodec.Timestamp(cp.ServerTime.AsTime().Add(15 * time.Second))
	cp.Capabilities = append(cp.Capabilities, agentwire.KubernetesInventoryCapability)
	p.recv <- cp
	if _, ok := receiveTest(t, p.out).(*workcodec.JournalProof); !ok {
		t.Fatal("expected journal proof before inventory")
	}
	report := receiveTest(t, p.out).(*workcodec.Observation)
	inventory, err := agentwire.ParseInventory(report, time.Now())
	if err != nil || len(inventory.Nodes) != 1 || inventory.Nodes[0].Allocatable["cpu"] != "2" {
		t.Fatalf("inventory = %+v, err = %v", inventory, err)
	}
	if skew := inventory.ObservedAt.Sub(cp.ServerTime.AsTime()); skew < 0 || skew > 6*time.Second {
		t.Fatalf("inventory time differs from signed CP clock by %v", skew)
	}
	if err := agentwire.VerifyInventorySignature(report, public); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := receiveTest(t, result); !errors.Is(err, context.Canceled) && !errors.Is(err, io.EOF) {
		t.Fatalf("expected the session to stop after cancellation: %v", err)
	}
}

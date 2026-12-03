package session

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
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
	s.Identity.TargetKind = agentv1.TargetKind_TARGET_KIND_CLUSTER
	s.Identity.Roles = []agentv1.AgentRole{agentv1.AgentRole_AGENT_ROLE_CLUSTER_CONNECTOR}
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s.Sign = func(_ context.Context, input []byte) ([]byte, error) { return ed25519.Sign(key, input), nil }

	cp, result, cancel := startTest(t, s, p)
	cp.ObservationMode = agentwire.ObserveOnly
	cp.Capabilities = append(cp.Capabilities, agentwire.KubernetesInventoryCapability)
	p.recv <- cp
	receiveTest(t, p.out).(*workcodec.JournalProof)
	report := receiveTest(t, p.out).(*workcodec.Observation)
	inventory, err := agentwire.ParseInventory(report, time.Now())
	if err != nil || len(inventory.Nodes) != 1 || inventory.Nodes[0].Allocatable["cpu"] != "2" {
		t.Fatalf("inventory = %+v, err = %v", inventory, err)
	}
	if err := agentwire.VerifyInventorySignature(report, public); err != nil {
		t.Fatal(err)
	}
	cancel()
	receiveTest(t, result)
}

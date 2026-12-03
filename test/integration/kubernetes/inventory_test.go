//go:build integration && k3s_inventory

package kubernetes_test

import (
	"os"
	"slices"
	"strings"
	"testing"

	adapter "github.com/codename-dev/codename/internal/adapters/kubernetes"
	"github.com/codename-dev/codename/internal/domain/inventory"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/testkit"
)

func TestNodeInventoryOnK3s(t *testing.T) {
	name := os.Getenv("R3B_INVENTORY_NODE")
	agent := os.Getenv("R3B_INVENTORY_AGENT")
	if !strings.HasPrefix(name, "cdn-it-") || !strings.HasPrefix(agent, name+"-") || os.Getenv("R3B_DISPOSABLE_PROFILE") != "1" {
		t.Fatal("inventory requires a two-node disposable fixture")
	}
	config, _, err := testkit.OpenK3s(os.Getenv("KUBECONFIG"))
	check(t, err)
	executor, err := adapter.New(config, adapter.Config{
		Target:       runtime.TargetRef{Kind: work.RuntimeKubernetes, TargetID: work.ID{1}, AgentID: work.ID{2}},
		Installation: work.ID{3}, Namespace: "default", Controller: "fixture", Class: "fixture", TLSSecret: "fixture",
		Profile: runtime.ProfileIngress, EnableExperimentalIngress: true,
	})
	check(t, err)
	nodes, err := executor.KubernetesNodes(t.Context())
	check(t, err)
	if len(nodes) != 2 {
		t.Fatalf("got %d nodes, want 2", len(nodes))
	}
	required := map[string]string{"codename.example/placement-inventory": "east"}
	var eligible []string
	var foundAgent bool
	for _, node := range nodes {
		if !node.Ready {
			t.Fatalf("missing node status: %+v", node)
		}
		reasons := inventory.KubernetesNodeReasons(node, required)
		if len(reasons) == 0 {
			eligible = append(eligible, node.Name)
		}
		if node.Name == agent {
			foundAgent = true
			if !slices.Contains(reasons, "labels-mismatch") {
				t.Fatalf("unlabeled node did not report labels-mismatch: %v", reasons)
			}
		}
	}
	if !foundAgent {
		t.Fatalf("inventory did not include agent node %s", agent)
	}
	if !slices.Equal(eligible, []string{name}) {
		t.Fatalf("eligible nodes = %v, want [%s]", eligible, name)
	}
}

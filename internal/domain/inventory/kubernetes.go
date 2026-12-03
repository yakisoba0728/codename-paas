package inventory

import (
	"slices"

	"github.com/codename-dev/codename/internal/ports/runtime"
)

// KubernetesNodeReasons evaluates the constraints reported by the connector.
func KubernetesNodeReasons(node runtime.KubernetesNode, labels map[string]string) []string {
	if node.InventoryLimited {
		return []string{"inventory-limit"}
	}
	reasons := make([]string, 0, 4)
	if !node.Ready {
		reasons = append(reasons, "node-not-ready")
	}
	if node.Unschedulable {
		reasons = append(reasons, "node-unschedulable")
	}
	for key, value := range labels {
		if actual, ok := node.Labels[key]; !ok || actual != value {
			reasons = append(reasons, "labels-mismatch")
			break
		}
	}
	if slices.ContainsFunc(node.Taints, func(taint runtime.KubernetesNodeTaint) bool {
		return taint.Effect == "NoSchedule" || taint.Effect == "NoExecute"
	}) {
		reasons = append(reasons, "untolerated-taint")
	}
	return reasons
}

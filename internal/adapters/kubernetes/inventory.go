package kubernetes

import (
	"context"
	"maps"
	"slices"

	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

func (e *Executor) KubernetesNodes(ctx context.Context) ([]runtime.KubernetesNode, error) {
	page, err := e.kube.CoreV1().Nodes().List(ctx, meta.ListOptions{Limit: runtime.KubernetesInventoryMaxNodes + 1})
	if err != nil {
		return nil, err
	}
	if page.Continue != "" || len(page.Items) > runtime.KubernetesInventoryMaxNodes {
		return nil, errcode.RUN002
	}
	result := make([]runtime.KubernetesNode, 0, len(page.Items))
	for _, row := range page.Items {
		if row.DeletionTimestamp == nil {
			result = append(result, inventoryNode(row))
		}
	}
	return result, nil
}

func inventoryNode(row core.Node) runtime.KubernetesNode {
	node := runtime.KubernetesNode{
		Name: row.Name, Labels: maps.Clone(row.Labels), Unschedulable: row.Spec.Unschedulable,
		Ready: slices.ContainsFunc(row.Status.Conditions, func(c core.NodeCondition) bool {
			return c.Type == core.NodeReady && c.Status == core.ConditionTrue
		}),
		Allocatable: make(map[string]string),
	}
	for _, taint := range row.Spec.Taints {
		node.Taints = append(node.Taints, runtime.KubernetesNodeTaint{Key: taint.Key, Effect: string(taint.Effect)})
	}
	for key, quantity := range row.Status.Allocatable {
		node.Allocatable[string(key)] = quantity.String()
	}
	return node
}

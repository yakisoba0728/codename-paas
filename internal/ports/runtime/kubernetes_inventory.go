package runtime

import (
	"context"
	"time"
)

const (
	KubernetesInventoryMaxAge   = 2 * time.Minute
	KubernetesInventoryMaxNodes = 500
)

type KubernetesInventoryReader interface {
	KubernetesNodes(context.Context) ([]KubernetesNode, error)
}

type KubernetesNode struct {
	Name                 string
	Labels               map[string]string
	Ready, Unschedulable bool
	Taints               []KubernetesNodeTaint
	InventoryLimited     bool `json:"InventoryLimited,omitempty"`
}

type KubernetesNodeTaint struct {
	Key, Effect string
}

type KubernetesInventory struct {
	Agent, Target                 ID
	Enrollment, Trust, Generation int64
	ObservedAt                    time.Time
	Nodes                         []KubernetesNode
}

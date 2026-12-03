package session

import (
	"context"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

func (l *live) reportInventory(ctx context.Context) error {
	reader, ok := l.Executor.(runtime.KubernetesInventoryReader)
	if !ok || l.cp.ObservationMode == agentwire.Diverged || !agentwire.KubernetesInventoryPeer(l.hello) ||
		!slices.Contains(l.cp.Capabilities, agentwire.KubernetesInventoryCapability) {
		return nil
	}
	read, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	nodes, err := reader.KubernetesNodes(read)
	if err != nil {
		// A failed collection leaves the last complete snapshot to expire.
		return nil
	}
	observed := time.Now()
	if adjusted, safe := l.time.estimate(observed); safe {
		observed = adjusted
	}
	return l.observe(ctx, agentwire.InventoryObservation(l.hello, observed, nodes))
}

package session

import (
	"context"
	"time"

	"github.com/codename-dev/codename/internal/transport/agentwire"
)

func (l *live) reportCluster(ctx context.Context) error {
	if !l.writable || l.VerifyCluster == nil || !agentwire.KubernetesInventoryPeer(l.hello) {
		return nil
	}
	probe, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	err := l.VerifyCluster(probe)
	now, safe := l.time.estimate(time.Now())
	if !safe {
		return nil
	}
	return l.observe(ctx, agentwire.ClusterVerification(now, err == nil))
}

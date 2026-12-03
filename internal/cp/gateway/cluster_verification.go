package gateway

import (
	"context"
	"slices"

	"github.com/codename-dev/codename/internal/transport/agentwire"
)

type clusterVerificationRecorder interface {
	RecordClusterVerification(context.Context, Peer, string, *agentwire.Observation) error
}

func (g *Gateway) clusterVerification(ctx context.Context, l live, report *agentwire.Observation) error {
	recorder, ok := g.Authority.(clusterVerificationRecorder)
	if !ok || l.mode != agentwire.Normal || !agentwire.KubernetesInventoryPeer(l.peer.Identity) ||
		!slices.ContainsFunc(l.checkpoint.Capabilities, agentwire.IsGatewayBindingCapability) {
		return agentwire.Denied()
	}
	return recorder.RecordClusterVerification(ctx, l.peer, l.checkpoint.SessionId, report)
}

package gateway

import (
	"context"
	"sync"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

type EdgeRelay struct {
	Relay
	mu      sync.Mutex
	streams map[edgePeer]chan *agentwire.SignedEnvelope
}

type edgePeer struct {
	installation, organization, agent string
	enrollment, trust                 uint64
}

func (r *EdgeRelay) Work(ctx context.Context, scope Scope) <-chan *agentwire.SignedEnvelope {
	peer := edgePeer{scope.Installation, scope.Organization, scope.Agent, scope.EnrollmentGeneration, scope.TrustGeneration}
	edge := make(chan *agentwire.SignedEnvelope, 1)
	r.mu.Lock()
	if r.streams == nil {
		r.streams = make(map[edgePeer]chan *agentwire.SignedEnvelope)
	}
	r.streams[peer] = edge
	r.mu.Unlock()
	output := make(chan *agentwire.SignedEnvelope)
	go r.forwardWork(ctx, peer, edge, output, r.Relay.Work(ctx, scope))
	return output
}

func (r *EdgeRelay) forwardWork(ctx context.Context, peer edgePeer,
	edge, output chan *agentwire.SignedEnvelope, other <-chan *agentwire.SignedEnvelope) {
	defer close(output)
	defer func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.streams[peer] == edge {
			delete(r.streams, peer)
		}
	}()
	for {
		var envelope *agentwire.SignedEnvelope
		select {
		case <-ctx.Done():
			return
		case envelope = <-edge:
		case frame, open := <-other:
			if !open {
				other = nil
				continue
			}
			envelope = frame
		}
		select {
		case <-ctx.Done():
			return
		case output <- envelope:
		}
	}
}

func (r *EdgeRelay) Publish(ctx context.Context, signed ports.SignedEnvelope) error {
	envelope := new(agentwire.SignedEnvelope)
	if agentwire.Decode(ports.WirePayload(signed).Bytes(), envelope) != nil ||
		envelope.ExpiresAt.CheckValid() != nil || len(envelope.Signature) != 64 {
		return cpipc.ErrDenied
	}
	if err := validateEdgeWork(envelope); err != nil {
		return cpipc.ErrDenied
	}
	if !envelope.ExpiresAt.AsTime().After(time.Now()) {
		return cpipc.ErrDenied
	}
	peer := edgePeer{envelope.InstallationId, envelope.OrgId, envelope.AgentId, envelope.EnrollmentGeneration, envelope.TrustGeneration}
	r.mu.Lock()
	defer r.mu.Unlock()
	stream := r.streams[peer]
	select {
	case <-ctx.Done():
		return ctx.Err()
	case stream <- envelope:
		return nil
	default:
		return cpipc.ErrUnavailable
	}
}

func validateEdgeWork(envelope *agentwire.SignedEnvelope) error {
	action, err := agentwire.EnvelopeAction(envelope)
	if err != nil {
		return err
	}
	if action == work.ActionEnsureTunnelConnector || action == work.ActionRetireTunnelConnector {
		_, err = agentwire.BindTunnelConnector(envelope)
		return err
	}
	if envelope.Role == agentwire.ClusterConnector {
		_, _, _, err = agentwire.CheckKubernetesRouteEnvelope(envelope)
		return err
	}
	_, err = agentwire.BindEdgeRoute(envelope)
	return err
}

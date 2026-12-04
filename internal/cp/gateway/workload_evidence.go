package gateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

func workloadEvidencePeer(l live) bool {
	return l.mode == agentwire.Normal && l.connection != nil && l.peer.Identity.GetTargetKind() == agentwire.ServerTarget &&
		slices.Contains(l.peer.Identity.GetRoles(), agentwire.WorkloadRole)
}

func boundReport(l live, report *agentwire.Observation) bool {
	scope, proof := l.scope(), report.GetReportProof()
	return proof.GetAgentId() == scope.Agent && proof.GetSessionId() == scope.Session &&
		bytes.Equal(proof.GetSessionChallenge(), l.checkpoint.GetSessionChallenge())
}

func signedByPeer(s stream, report *agentwire.Observation) bool {
	key, ok := s.transport.cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return false
	}
	_, err := agentwire.VerifiedReportInput(report, key)
	return err == nil
}

func (g *Gateway) queueReport(ctx context.Context, l live, frame []byte) error {
	scope := l.scope()
	if err := g.check(ctx, l.peer, scope.Session); err != nil {
		return err
	}
	if err := g.Inbox.Insert(ctx, scope, frame); err != nil {
		return agentwire.Unavailable()
	}
	return nil
}

func (g *Gateway) recordWorkloadEvidence(ctx context.Context, s stream, l live, report *agentwire.Observation, connector bool, now time.Time) error {
	if !boundReport(l, report) {
		return agentwire.Denied()
	}
	proof, err := agentwire.ParseWorkloadEvidence(report, now)
	if err != nil || proof.Connector != connector || !g.admitWorkloadEvidence(l, proof.Resource, connector, now) {
		return nil
	}
	if !signedByPeer(s, report) {
		return agentwire.Denied()
	}
	frame, err := agentwire.WorkloadEvidenceFrame(report)
	if err != nil {
		return agentwire.Denied()
	}
	return g.queueReport(ctx, l, frame)
}

// Connector candidates and node inventory report independently. Giving each
// candidate its own cadence prevents inventory from breaking ready intervals.
func (g *Gateway) admitWorkloadEvidence(l live, resource work.ID, connector bool, now time.Time) bool {
	if connector {
		return l.connection.candidateReports.admitAfter(resource, work.Digest{}, now, 3*time.Second)
	}
	allowed, _, _ := g.inventoryLimits.admit(l.scope(), &l.connection.workloadReports, now)
	return allowed
}

func (g *Gateway) receiveObservation(ctx context.Context, s stream, l live, message *agentwire.Observation) error {
	now := time.Now()
	connector := agentwire.KubernetesInventoryPeer(l.peer.Identity)
	if _, ok := agentwire.ClusterVerificationStatus(message); ok {
		return g.clusterVerification(ctx, l, message)
	}
	switch {
	case message.KubernetesInventory != nil:
		return g.inventory(ctx, s, l, message, now)
	case agentwire.HasDockerServing(message):
		if workloadEvidencePeer(l) && slices.Contains(l.checkpoint.Capabilities, agentwire.DockerServingCapability) {
			return g.recordResourceObservation(ctx, s, l, message, now)
		}
		return nil
	case workloadEvidencePeer(l):
		return g.recordWorkloadEvidence(ctx, s, l, message, false, now)
	case connector && agentwire.IsConnectorCandidate(message):
		if l.mode == agentwire.Normal && l.connection != nil {
			return g.recordWorkloadEvidence(ctx, s, l, message, true, now)
		}
		return nil
	case connector || edgeObservationPeer(l):
		return g.recordResourceObservation(ctx, s, l, message, now)
	default:
		return g.Relay.Observe(ctx, l.scope(), message)
	}
}

package gateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/transport/agentwire"
)

func workloadEvidencePeer(l live) bool {
	return l.mode == agentwire.Normal && l.connection != nil && l.peer.Identity.GetTargetKind() == agentwire.ServerTarget &&
		slices.Contains(l.peer.Identity.GetRoles(), agentwire.WorkloadRole)
}

func (g *Gateway) recordWorkloadEvidence(ctx context.Context, s stream, l live, report *agentwire.Observation, now time.Time) error {
	scope, proof := l.scope(), report.GetReportProof()
	if proof.GetAgentId() != scope.Agent || proof.GetSessionId() != scope.Session ||
		!bytes.Equal(proof.GetSessionChallenge(), l.checkpoint.GetSessionChallenge()) {
		return agentwire.Denied()
	}
	if _, err := agentwire.ParseWorkloadEvidence(report, now); err != nil {
		return nil
	}
	allowed, _, _ := g.inventoryLimits.admit(scope, &l.connection.workloadReports, now)
	if !allowed {
		return nil
	}
	key, ok := s.transport.cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return agentwire.Denied()
	}
	if _, err := agentwire.VerifyWorkloadEvidence(report, key); err != nil {
		return agentwire.Denied()
	}
	frame, err := agentwire.WorkloadEvidenceFrame(report)
	if err != nil {
		return agentwire.Denied()
	}
	if err := g.check(ctx, l.peer, scope.Session); err != nil {
		return err
	}
	if err := g.Inbox.Insert(ctx, scope, frame); err != nil {
		return agentwire.Unavailable()
	}
	return nil
}

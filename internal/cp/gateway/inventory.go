package gateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"log/slog"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/transport/agentwire"
)

func boundInventory(l live, scope Scope, report *agentwire.Observation) bool {
	snapshot, proof := report.GetKubernetesInventory(), report.GetReportProof()
	return snapshot != nil && proof != nil && l.mode != agentwire.Diverged && agentwire.KubernetesInventoryPeer(l.peer.Identity) &&
		slices.Contains(l.checkpoint.Capabilities, agentwire.KubernetesInventoryCapability) &&
		proof.AgentId == scope.Agent && snapshot.TargetId == l.hello.TargetId &&
		snapshot.EnrollmentGeneration == scope.EnrollmentGeneration && snapshot.TrustGeneration == scope.TrustGeneration &&
		proof.SessionId == scope.Session && bytes.Equal(proof.SessionChallenge, l.checkpoint.SessionChallenge)
}

func (g *Gateway) inventory(ctx context.Context, s stream, l live, report *agentwire.Observation) error {
	scope := l.scope()
	if !boundInventory(l, scope, report) {
		return agentwire.Denied()
	}
	key, ok := s.transport.cert.PublicKey.(ed25519.PublicKey)
	if !ok || agentwire.VerifyInventorySignature(report, key) != nil {
		return agentwire.Denied()
	}
	if err := g.check(ctx, l.peer); err != nil {
		return err
	}
	snapshot, err := agentwire.ParseInventory(report, time.Now())
	if err != nil {
		g.rejectInventory(ctx, scope, "invalid observation")
		return nil
	}
	if skipped := len(report.KubernetesInventory.Nodes) - len(snapshot.Nodes); skipped > 0 {
		slog.WarnContext(ctx, "Kubernetes inventory nodes skipped", "agent_id", scope.Agent, "nodes", skipped, "reason", "label limit")
	}
	encoded, err := agentwire.Encode(report)
	if err != nil {
		return agentwire.Denied()
	}
	frame, err := agentwire.InventoryInboxFrame(s.transport.cert.SerialNumber.Bytes(), encoded)
	if err != nil {
		g.rejectInventory(ctx, scope, "inbox frame limit")
		return nil
	}
	if err := g.Inbox.Insert(ctx, scope, frame); err != nil {
		return agentwire.Unavailable()
	}
	return nil
}

func (g *Gateway) rejectInventory(ctx context.Context, scope Scope, reason string) {
	err := g.Inbox.Insert(ctx, scope, agentwire.InventoryRejectionFrame())
	slog.WarnContext(ctx, "Kubernetes inventory rejected", "agent_id", scope.Agent, "reason", reason, "audit_enqueue_error", err)
}

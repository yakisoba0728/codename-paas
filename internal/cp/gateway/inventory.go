package gateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"log/slog"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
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

func (g *Gateway) inventory(ctx context.Context, s stream, l live, report *agentwire.Observation, now time.Time) error {
	scope := l.scope()
	if !boundInventory(l, scope, report) {
		return agentwire.Denied()
	}
	key, ok := s.transport.cert.PublicKey.(ed25519.PublicKey)
	if !ok || agentwire.VerifyInventorySignature(report, key) != nil {
		return agentwire.Denied()
	}
	if _, err := agentwire.ParseInventory(report, now); err != nil {
		reason := runtime.InventoryInvalidObservation
		if errors.Is(err, agentwire.ErrInventoryTime) {
			reason = runtime.InventoryObservationTime
		}
		return g.rejectInventory(ctx, l.peer, scope, l.inventory, reason, now)
	}
	encoded, err := agentwire.Encode(report)
	if err != nil {
		return agentwire.Denied()
	}
	frame, err := agentwire.InventoryInboxFrame(s.transport.cert.SerialNumber.Bytes(), encoded)
	if err != nil {
		return g.rejectInventory(ctx, l.peer, scope, l.inventory, runtime.InventoryInboxLimit, now)
	}
	if err := g.check(ctx, l.peer, scope.Session); err != nil {
		return err
	}
	if err := g.Inbox.Insert(ctx, scope, frame); err != nil {
		return agentwire.Unavailable()
	}
	return nil
}

func (g *Gateway) rejectInventory(ctx context.Context, peer Peer, scope Scope, session *inventorySession, reason runtime.InventoryRejectionReason, now time.Time) error {
	admitted, suppressed := g.inventoryLimits.audit(scope, session, reason, now)
	if !admitted {
		return nil
	}
	if err := g.check(ctx, peer, scope.Session); err != nil {
		return err
	}
	agent, err := work.ParseID(scope.Agent)
	if err != nil || agent == (work.ID{}) {
		return agentwire.Denied()
	}
	frame := agentwire.InventoryRejectionFrame(runtime.InventoryRejection{Agent: agent, Reason: reason, Suppressed: suppressed})
	err = g.Inbox.Insert(ctx, scope, frame)
	slog.WarnContext(ctx, "Kubernetes inventory rejected", "agent_id", scope.Agent, "reason", reason.String(),
		"suppressed_reports", suppressed, "audit_enqueue_error", err)
	return nil
}

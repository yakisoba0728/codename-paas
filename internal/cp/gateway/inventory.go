package gateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/transport/agentwire"
)

func (g *Gateway) inventory(ctx context.Context, s stream, l live, report *agentwire.Observation) error {
	snapshot, err := agentwire.ParseInventory(report, time.Now())
	scope, proof := l.scope(), report.GetReportProof()
	if err != nil || l.mode == agentwire.Diverged || !agentwire.KubernetesInventoryPeer(l.peer.Identity) ||
		!slices.Contains(l.checkpoint.Capabilities, agentwire.KubernetesInventoryCapability) ||
		snapshot.Agent.String() != scope.Agent || snapshot.Target.String() != l.hello.TargetId ||
		report.KubernetesInventory.EnrollmentGeneration != scope.EnrollmentGeneration || report.KubernetesInventory.TrustGeneration != scope.TrustGeneration ||
		proof.SessionId != scope.Session || !bytes.Equal(proof.SessionChallenge, l.checkpoint.SessionChallenge) {
		return agentwire.Denied()
	}
	key, ok := s.transport.cert.PublicKey.(ed25519.PublicKey)
	if !ok || agentwire.VerifyInventorySignature(report, key) != nil {
		return agentwire.Denied()
	}
	if err := g.check(ctx, l.peer); err != nil {
		return err
	}
	encoded, err := agentwire.Encode(report)
	if err != nil {
		return agentwire.Denied()
	}
	frame, err := agentwire.InventoryInboxFrame(s.transport.cert.SerialNumber.Bytes(), encoded)
	if err != nil {
		return agentwire.Denied()
	}
	if err := g.Inbox.Insert(ctx, scope, frame); err != nil {
		return agentwire.Unavailable()
	}
	return nil
}

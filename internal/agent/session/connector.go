package session

import (
	"context"
	"log/slog"
	"time"

	"github.com/codename-dev/codename/internal/workcodec"
)

func (l *live) reconcileConnector(ctx context.Context, w *workcodec.SignedEnvelope, sessionID string,
	current func(context.Context) (time.Time, error)) error {
	h := l.hello
	if l.ReconnectConnector == nil || sessionID != l.cp.SessionId || w.Step != 4 || w.ResourceId != w.OperationId ||
		h.InstallationId != w.InstallationId || h.OrgId != w.OrgId || h.AgentId != w.AgentId || h.TargetId != w.TargetId ||
		h.TrustGeneration != w.TrustGeneration || h.EnrollmentGeneration != w.EnrollmentGeneration ||
		l.cp.PolicyGeneration != w.PolicyGeneration || l.cp.ProtocolVersion != w.ProtocolVersion ||
		l.reconciled[w.ResourceId] >= w.ResourceGeneration {
		return nil
	}
	deadline, err := current(ctx)
	if err != nil {
		return err
	}
	bounded, cancel := context.WithDeadline(ctx, connectorDeadline(deadline))
	defer cancel()
	if err := l.ReconnectConnector(bounded, w); err != nil {
		slog.WarnContext(ctx, "edge connector reconciliation failed")
		return nil
	}
	if l.reconciled == nil {
		l.reconciled = make(map[string]uint64)
	}
	l.reconciled[w.ResourceId] = w.ResourceGeneration
	return nil
}

func connectorDeadline(deadline time.Time) time.Time {
	local := time.Now().Add(25 * time.Second)
	if deadline.Before(local) {
		return deadline
	}
	return local
}

package gateway

import (
	"context"

	"github.com/codename-dev/codename/internal/transport/agentwire"
)

func (g *Gateway) checkRotation(ctx context.Context, l live) error {
	if g.Rotation == nil || l.mode != agentwire.Normal {
		return agentwire.Denied()
	}
	return g.check(ctx, l.peer, l.checkpoint.SessionId)
}

func (g *Gateway) beginRotation(ctx context.Context, s stream, l live, message *agentwire.SealingKeyRotationRequest) error {
	if err := g.checkRotation(ctx, l); err != nil {
		return err
	}
	result, err := g.Rotation.BeginRotation(ctx, l.peer, l.checkpoint.SessionId, message)
	if err != nil {
		return authorityEnd(err)
	}
	if result == nil {
		return agentwire.Denied()
	}
	return s.Send(result)
}

func (g *Gateway) finishRotation(ctx context.Context, s stream, l live, message *agentwire.SealingKeyRotation) error {
	if err := g.checkRotation(ctx, l); err != nil {
		return err
	}
	result, err := g.Rotation.FinishRotation(ctx, l.peer, l.checkpoint.SessionId, message)
	if err != nil {
		return authorityEnd(err)
	}
	if result == nil {
		return agentwire.Denied()
	}
	return s.Send(result)
}

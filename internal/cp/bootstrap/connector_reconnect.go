package bootstrap

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

func (r signedConnectors) reconcile(ctx context.Context, run func(context.Context) error) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	return waitProductPair(cancel, func() error { return run(runCtx) }, func() error {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for runCtx.Err() == nil {
			if err := r.reconnect(runCtx); err != nil && !errors.Is(err, cpipc.ErrUnavailable) && runCtx.Err() == nil {
				slog.WarnContext(runCtx, "edge connector reconciliation failed")
			}
			select {
			case <-runCtx.Done():
			case <-ticker.C:
			}
		}
		return nil
	})
}

func (r signedConnectors) reconnect(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	claim, payload, err := r.store.ActiveTunnelConnector(ctx, r.edge.Organization, r.edge.Group)
	if err != nil || claim.Session == (work.ID{}) || claim.Server != r.edge.Server {
		return err
	}
	raw, err := r.sealedInput(claim, payload)
	if err != nil {
		return err
	}
	signed, err := r.signer.SignConnectorReconnect(ctx, cpipc.ConnectorReconnect{
		Organization: claim.Organization, Group: claim.Group, Tunnel: claim.Tunnel, Input: raw,
	})
	if err != nil {
		return err
	}
	return r.publish(ctx, signed)
}

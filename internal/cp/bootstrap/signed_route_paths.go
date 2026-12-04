package bootstrap

import (
	"context"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/providers"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

// RouteConnector coordinates the approved Cloudflare ingress and public probe.
type RouteConnector interface {
	PrepareIngress(context.Context, ports.ApprovedStepRef, ports.RouteNetworkWork, bool) error
	WithdrawIngress(context.Context, ports.ApprovedStepRef, ports.RouteNetworkWork, bool) error
	ProbePublic(context.Context, ports.ApprovedStepRef, ports.RouteNetworkWork, providers.Exposure) error
}

type signedRoutePaths struct {
	store     *postgres.Store
	signer    cpipc.StepSigner
	publish   EdgeWorkPublisher
	connector RouteConnector
}

func (p signedRoutePaths) Prepare(ctx context.Context, parent ports.ApprovedStepRef, approved ports.RouteNetworkWork,
	path providers.Exposure) error {
	if path == providers.Edge {
		if err := p.connector.PrepareIngress(ctx, parent, approved, true); err != nil {
			return err
		}
	}
	if err := p.agentPath(ctx, parent, 2); err != nil {
		return err
	}
	if path == providers.Tunnel {
		return p.connector.PrepareIngress(ctx, parent, approved, false)
	}
	return nil
}

func (p signedRoutePaths) Probe(ctx context.Context, parent ports.ApprovedStepRef, approved ports.RouteNetworkWork,
	path providers.Exposure) error {
	return p.connector.ProbePublic(ctx, parent, approved, path)
}

func (p signedRoutePaths) Retire(ctx context.Context, parent ports.ApprovedStepRef, approved ports.RouteNetworkWork,
	path providers.Exposure) error {
	step := work.StepNumber(3)
	discarding := string(path) == approved.To
	switch {
	case approved.Delete:
		step = 2
	case discarding:
		step = 4
	}
	retired, err := p.store.RetireRevokedRoutePath(ctx, parent.Fence, approved, step)
	if err != nil {
		return err
	}
	if !retired {
		if err := p.agentPath(ctx, parent, step); err != nil {
			return err
		}
	}
	if path == providers.Tunnel {
		return p.connector.WithdrawIngress(ctx, parent, approved, discarding)
	}
	return nil
}

func (p signedRoutePaths) agentPath(ctx context.Context, parent ports.ApprovedStepRef, number work.StepNumber) error {
	outcome, err := p.store.RoutePathOutcome(ctx, parent, number)
	if err != nil || outcome != 0 {
		return routePathError(outcome, err)
	}
	key := parent.Key
	key.Step = number
	intent, err := p.store.EdgeWork(ctx, key, agentwire.BindApprovedRouteBackends)
	if err != nil {
		return err
	}
	if intent == nil {
		return errcode.ROUTE002
	}
	if err := dispatchEdgeWork(ctx, p.store, p.signer, p.publish, key, *intent); err != nil && !errors.Is(err, postgres.ErrAlreadyDone) {
		return err
	}
	wait := time.NewTicker(250 * time.Millisecond)
	defer wait.Stop()
	for ctx.Err() == nil {
		outcome, err = p.store.RoutePathOutcome(ctx, parent, number)
		if err != nil || outcome != 0 {
			return routePathError(outcome, err)
		}
		select {
		case <-ctx.Done():
		case <-wait.C:
		}
	}
	return heldRoutePath{}
}

type heldRoutePath struct{}

func (heldRoutePath) Error() string        { return errcode.WORK002.Error() }
func (heldRoutePath) OutcomeUnknown() bool { return true }

func routePathError(outcome runtime.Outcome, err error) error {
	if err != nil {
		return err
	}
	switch outcome {
	case runtime.OutcomeObserved:
		return nil
	case runtime.OutcomeRejected:
		return errcode.ROUTE002
	case runtime.OutcomeUnknown:
		return heldRoutePath{}
	default:
		return errcode.WORK001
	}
}

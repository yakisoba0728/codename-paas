package executor

import (
	"context"
	"errors"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

type EdgeRenderer interface {
	runtime.RouteRenderer
	LastKnownRoute(context.Context, runtime.ID) (runtime.LastKnownRoute, error)
	Remove(context.Context, runtime.VerifiedEnvelope) (runtime.RouteReceipt, error)
}

type EdgeRoutes struct {
	Renderer EdgeRenderer
	Target   work.TargetRef
}

var _ runtime.RuntimeExecutor = EdgeRoutes{}

func (e EdgeRoutes) Capabilities(_ context.Context, target runtime.TargetRef) (runtime.CapabilitySet, error) {
	if e.Renderer == nil || target != e.Target || target.Kind != work.RuntimeDocker {
		return runtime.CapabilitySet{}, runtime.ErrUnsupported
	}
	return runtime.CapabilitySet{Runtime: work.RuntimeDocker}, nil
}

func (e EdgeRoutes) Observe(ctx context.Context, target runtime.TargetRef, resource runtime.ResourceRef) (runtime.Observation, error) {
	if _, err := e.Capabilities(ctx, target); err != nil {
		return runtime.Observation{}, err
	}
	seen, err := e.Renderer.Observe(ctx, resource)
	if err != nil {
		return runtime.Observation{}, err
	}
	return runtime.Observation{Resource: resource, Target: target, Ready: !seen.ReadyAt.IsZero(), ObservedAt: seen.ReadyAt}, nil
}

func (e EdgeRoutes) Apply(ctx context.Context, envelope runtime.VerifiedEnvelope) (runtime.Receipt, error) {
	caps, err := e.Capabilities(ctx, envelope.Target())
	if err != nil {
		return runtime.Receipt{}, err
	}
	route, ok := envelope.Action().(workcodec.EdgeRouteAction)
	if !ok {
		return runtime.Receipt{}, errcode.AGENT003
	}
	var receipt runtime.RouteReceipt
	if route.Remove {
		receipt, err = e.Renderer.Remove(ctx, envelope)
	} else {
		receipt, err = e.publish(ctx, envelope, route.Intent, caps)
	}
	if errors.Is(err, runtime.ErrRouteRestored) {
		return runtime.Receipt{Outcome: runtime.OutcomeRejected, Code: string(errcode.ROUTE002), Resource: route.Resource()}, nil
	}
	if err != nil {
		return runtime.Receipt{}, err
	}
	return runtime.Receipt{Outcome: runtime.OutcomeObserved, Resource: receipt.Resource, ObservedAt: receipt.AppliedAt}, nil
}

func (e EdgeRoutes) publish(ctx context.Context, envelope runtime.VerifiedEnvelope, intent runtime.RouteIntent, caps runtime.CapabilitySet) (runtime.RouteReceipt, error) {
	if len(e.Renderer.Validate(intent, caps)) != 0 {
		return runtime.RouteReceipt{}, errcode.ROUTE002
	}
	last, err := e.Renderer.LastKnownRoute(ctx, intent.Resource.ID)
	if err != nil {
		return runtime.RouteReceipt{}, err
	}
	prepared, err := e.Renderer.Prepare(ctx, last, intent)
	if err != nil {
		return runtime.RouteReceipt{}, err
	}
	return e.Renderer.Apply(ctx, envelope, prepared)
}

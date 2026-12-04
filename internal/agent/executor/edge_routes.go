package executor

import (
	"context"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

type EdgeRenderer interface {
	runtime.RouteRenderer
	ObserveLocal(context.Context, runtime.ResourceRef) (runtime.RouteObservation, error)
	LastKnownRoute(context.Context, runtime.ID) (runtime.LastKnownRoute, error)
	Remove(context.Context, runtime.VerifiedEnvelope) (runtime.RouteReceipt, error)
}

type EdgeRoutes struct {
	Renderer EdgeRenderer
	Tunnel   EdgeRenderer
	Target   work.TargetRef
}

var _ runtime.RuntimeExecutor = EdgeRoutes{}

func (e EdgeRoutes) Capabilities(_ context.Context, target runtime.TargetRef) (runtime.CapabilitySet, error) {
	if (e.Renderer == nil && e.Tunnel == nil) || target != e.Target || target.Kind != work.RuntimeDocker {
		return runtime.CapabilitySet{}, runtime.ErrUnsupported
	}
	return runtime.CapabilitySet{Runtime: work.RuntimeDocker}, nil
}

func (e EdgeRoutes) Observe(ctx context.Context, target runtime.TargetRef, resource runtime.ResourceRef) (runtime.Observation, error) {
	if _, err := e.Capabilities(ctx, target); err != nil {
		return runtime.Observation{}, err
	}
	renderer := e.Renderer
	if e.Tunnel != nil {
		known, err := e.Tunnel.LastKnownRoute(ctx, resource.ID)
		if err != nil {
			return runtime.Observation{}, err
		}
		if known.Resource == resource || renderer == nil {
			renderer = e.Tunnel
		}
	}
	seen, err := renderer.Observe(ctx, resource)
	if err != nil && seen.Transition == nil {
		return runtime.Observation{}, err
	}
	return runtime.Observation{Resource: seen.Resource, Target: target, Edge: &seen,
		Ready: !seen.ReadyAt.IsZero(), ObservedAt: time.Now().UTC()}, nil
}

func (e EdgeRoutes) OwnedResources(ctx context.Context, target runtime.TargetRef) ([]runtime.ResourceRef, error) {
	if _, err := e.Capabilities(ctx, target); err != nil {
		return nil, err
	}
	found := make(map[work.ID]runtime.ResourceRef)
	for _, renderer := range []EdgeRenderer{e.Renderer, e.Tunnel} {
		reader, ok := renderer.(interface {
			OwnedRoutes(context.Context) ([]runtime.ResourceRef, error)
		})
		if !ok {
			continue
		}
		refs, err := reader.OwnedRoutes(ctx)
		if err != nil {
			return nil, err
		}
		for _, ref := range refs {
			if _, duplicate := found[ref.ID]; duplicate {
				found[ref.ID] = runtime.ResourceRef{}
			} else {
				found[ref.ID] = ref
			}
		}
	}
	var result []runtime.ResourceRef
	for _, ref := range found {
		if ref.ID != (work.ID{}) {
			result = append(result, ref)
		}
	}
	return result, nil
}

func (e EdgeRoutes) Apply(ctx context.Context, envelope runtime.VerifiedEnvelope) (runtime.Receipt, error) {
	caps, err := e.Capabilities(ctx, envelope.Target())
	if err != nil {
		return runtime.Receipt{}, err
	}
	route, ok := envelope.Action().(work.EdgeRouteAction)
	if !ok {
		return runtime.Receipt{}, errcode.AGENT003
	}
	renderer, other := e.Renderer, e.Tunnel
	if route.Profile == "tunnel" {
		renderer, other = e.Tunnel, e.Renderer
	}
	if renderer == nil {
		return runtime.Receipt{}, errcode.ROUTE002
	}
	var receipt runtime.RouteReceipt
	if route.Remove {
		receipt, err = withdrawEdgePath(ctx, envelope, route, renderer, other)
	} else {
		receipt, err = publishEdgePath(ctx, envelope, route.Intent, caps, renderer)
	}
	if errors.Is(err, runtime.ErrRouteRestored) {
		return runtime.Receipt{Outcome: runtime.OutcomeRejected, Code: string(errcode.ROUTE002), Resource: route.Resource()}, nil
	}
	if err != nil {
		return runtime.Receipt{}, err
	}
	return runtime.Receipt{Outcome: runtime.OutcomeObserved, Resource: receipt.Resource, ObservedAt: receipt.AppliedAt}, nil
}

func publishEdgePath(ctx context.Context, envelope runtime.VerifiedEnvelope, intent runtime.RouteIntent, caps runtime.CapabilitySet, renderer EdgeRenderer) (runtime.RouteReceipt, error) {
	if len(renderer.Validate(intent, caps)) != 0 {
		return runtime.RouteReceipt{}, errcode.ROUTE002
	}
	last, err := renderer.LastKnownRoute(ctx, intent.Resource.ID)
	if err != nil {
		return runtime.RouteReceipt{}, err
	}
	prepared, err := renderer.Prepare(ctx, last, intent)
	if err != nil {
		return runtime.RouteReceipt{}, err
	}
	return renderer.Apply(ctx, envelope, prepared)
}

func withdrawEdgePath(ctx context.Context, envelope runtime.VerifiedEnvelope, route work.EdgeRouteAction,
	renderer, other EdgeRenderer) (runtime.RouteReceipt, error) {
	if envelope.Key().Step == 3 || envelope.Key().Step == 4 {
		if err := requireHealthyAlternate(ctx, other, route.Resource(), envelope.Key().Step == 3); err != nil {
			return runtime.RouteReceipt{}, err
		}
	}
	return renderer.Remove(ctx, envelope)
}

func requireHealthyAlternate(ctx context.Context, other EdgeRenderer, ref runtime.ResourceRef, current bool) error {
	if other == nil {
		return errcode.ROUTE002
	}
	previous, err := other.LastKnownRoute(ctx, ref.ID)
	if err != nil || previous.Resource.ID != ref.ID || current && previous.Resource.Generation != ref.Generation {
		return errcode.ROUTE002
	}
	observe := other.Observe
	if current {
		// The worker confirms the new public path before signing retirement.
		observe = other.ObserveLocal
	}
	seen, err := observe(ctx, previous.Resource)
	if err != nil || seen.ReadyAt.IsZero() {
		return errcode.ROUTE002
	}
	return nil
}

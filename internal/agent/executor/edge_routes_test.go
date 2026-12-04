package executor

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

type observedEdgeRoute struct {
	last        runtime.ResourceRef
	ready       time.Time
	applyErr    error
	applyEvents []string
	observation []string
}

func (r *observedEdgeRoute) Validate(runtime.RouteIntent, runtime.CapabilitySet) runtime.Diagnostics {
	r.applyEvents = append(r.applyEvents, "validate")
	return nil
}

func (r *observedEdgeRoute) LastKnownRoute(context.Context, work.ID) (runtime.LastKnownRoute, error) {
	return runtime.LastKnownRoute{Resource: r.last}, nil
}

func (r *observedEdgeRoute) Prepare(_ context.Context, _ runtime.LastKnownRoute, intent runtime.RouteIntent) (runtime.PreparedRoute, error) {
	r.applyEvents = append(r.applyEvents, "prepare")
	return runtime.PreparedRoute{Resource: intent.Resource}, nil
}

func (r *observedEdgeRoute) Apply(_ context.Context, _ runtime.VerifiedEnvelope, route runtime.PreparedRoute) (runtime.RouteReceipt, error) {
	r.applyEvents = append(r.applyEvents, "apply")
	return runtime.RouteReceipt{Resource: route.Resource, AppliedAt: r.ready}, r.applyErr
}

func (r *observedEdgeRoute) Observe(_ context.Context, ref runtime.ResourceRef) (runtime.RouteObservation, error) {
	r.observation = append(r.observation, "public")
	return runtime.RouteObservation{Resource: ref, ReadyAt: r.ready}, nil
}

func (r *observedEdgeRoute) ObserveLocal(_ context.Context, ref runtime.ResourceRef) (runtime.RouteObservation, error) {
	r.observation = append(r.observation, "local")
	return runtime.RouteObservation{Resource: ref, ReadyAt: r.ready}, nil
}

func (r *observedEdgeRoute) Remove(_ context.Context, envelope runtime.VerifiedEnvelope) (runtime.RouteReceipt, error) {
	r.applyEvents = append(r.applyEvents, "remove")
	return runtime.RouteReceipt{Resource: envelope.Action().Resource(), AppliedAt: r.ready}, nil
}

var edgeExecutorTarget = work.TargetRef{Kind: work.RuntimeDocker, TargetID: work.ID{1}, AgentID: work.ID{2}}

func edgeRouteEnvelope(t *testing.T, target work.TargetRef, action work.EdgeRouteAction, step work.StepNumber) runtime.VerifiedEnvelope {
	t.Helper()
	envelope, err := runtime.BindVerifiedEnvelope(work.WorkKey{
		InstallationID: work.ID{3}, OrganizationID: work.ID{4}, OperationID: work.ID{5},
		Step: step, TargetID: target.TargetID,
	}, target, action, work.Digest{6})
	if err != nil {
		t.Fatal(err)
	}
	return envelope
}

func TestEdgeRoutesPublishesAndObservesTheSelectedProfile(t *testing.T) {
	ref := work.ResourceRef{ID: work.ID{7}, Generation: 2, Fence: 9}
	ready := time.Unix(1700000000, 0).UTC()
	for _, check := range []struct {
		name    string
		failure error
		outcome runtime.Outcome
		code    string
	}{
		{"observed change", nil, runtime.OutcomeObserved, ""},
		{"previous route restored", runtime.ErrRouteRestored, runtime.OutcomeRejected, string(errcode.ROUTE002)},
	} {
		t.Run(check.name, func(t *testing.T) {
			edge, tunnel := &observedEdgeRoute{}, &observedEdgeRoute{last: ref, ready: ready, applyErr: check.failure}
			routes := EdgeRoutes{Renderer: edge, Tunnel: tunnel, Target: edgeExecutorTarget}
			action := work.EdgeRouteAction{Intent: runtime.RouteIntent{Resource: ref, Hostname: "app.example.test"}, Profile: "tunnel"}
			result, err := routes.Apply(t.Context(), edgeRouteEnvelope(t, edgeExecutorTarget, action, 1))
			if err != nil || result.Outcome != check.outcome || result.Resource != ref || result.Code != check.code {
				t.Fatalf("tunnel result=%+v error=%v", result, err)
			}
			if !slices.Equal(tunnel.applyEvents, []string{"validate", "prepare", "apply"}) || len(edge.applyEvents) != 0 {
				t.Fatalf("apply used the wrong renderer: edge=%v tunnel=%v", edge.applyEvents, tunnel.applyEvents)
			}
			observation, err := routes.Observe(t.Context(), edgeExecutorTarget, ref)
			if err != nil || !observation.Ready || observation.Edge == nil || observation.Edge.ReadyAt != ready ||
				observation.Resource != ref || !slices.Equal(tunnel.observation, []string{"public"}) || len(edge.observation) != 0 {
				t.Fatalf("tunnel observation=%+v error=%v", observation, err)
			}
		})
	}
}

func TestEdgeRoutesRetirementRequiresTheApprovedAlternate(t *testing.T) {
	ref := work.ResourceRef{ID: work.ID{7}, Generation: 2, Fence: 9}
	previous := ref
	previous.Generation--
	ready := time.Unix(1700000000, 0).UTC()
	for _, check := range []struct {
		name         string
		step         work.StepNumber
		alternate    work.ResourceRef
		ready        time.Time
		observations []string
		remove       bool
	}{
		{"current path uses local health", 3, ref, ready, []string{"local"}, true},
		{"previous generation cannot replace current path", 3, previous, ready, nil, false},
		{"previous path requires public health", 4, previous, ready, []string{"public"}, true},
		{"unhealthy alternate keeps active route", 4, previous, time.Time{}, []string{"public"}, false},
	} {
		t.Run(check.name, func(t *testing.T) {
			edge := &observedEdgeRoute{ready: ready}
			tunnel := &observedEdgeRoute{last: check.alternate, ready: check.ready}
			routes := EdgeRoutes{Renderer: edge, Tunnel: tunnel, Target: edgeExecutorTarget}
			action := work.EdgeRouteAction{Intent: runtime.RouteIntent{Resource: ref}, Profile: "edge", Remove: true}
			result, err := routes.Apply(t.Context(), edgeRouteEnvelope(t, edgeExecutorTarget, action, check.step))
			if check.remove {
				if err != nil || result.Outcome != runtime.OutcomeObserved || result.ObservedAt != ready ||
					result.Resource != ref || !slices.Equal(edge.applyEvents, []string{"remove"}) {
					t.Fatalf("retirement result=%+v renderer=%v error=%v", result, edge.applyEvents, err)
				}
			} else if !errors.Is(err, errcode.ROUTE002) || len(edge.applyEvents) != 0 {
				t.Fatalf("denied retirement touched the active renderer: calls=%v error=%v", edge.applyEvents, err)
			}
			if !slices.Equal(tunnel.observation, check.observations) || len(tunnel.applyEvents) != 0 {
				t.Fatalf("alternate was used incorrectly: observes=%v applies=%v", tunnel.observation, tunnel.applyEvents)
			}
		})
	}
}

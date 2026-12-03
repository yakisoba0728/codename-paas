package routing

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

type routeExecutor struct {
	runtime.RuntimeExecutor
	outcome runtime.Outcome
	err     error
}

func (e routeExecutor) Apply(context.Context, runtime.VerifiedEnvelope) (runtime.Receipt, error) {
	return runtime.Receipt{Outcome: e.outcome}, e.err
}

func TestKubernetesRouteRecovery(t *testing.T) {
	now := time.Now()
	spec, auth := routeFixture(now)
	spec.Namespace, spec.Target.Kind = "apps", work.RuntimeKubernetes
	auth.backend.Scope = spec.Scope
	auth.backend.Capabilities = runtime.CapabilitySet{Runtime: spec.Target.Kind, RoutingProfile: runtime.ProfileGateway}
	auth.backend.TLS = KubernetesTLS{Host: spec.Host, Namespace: spec.Namespace, Issuer: "operator", Secret: "tls", ExpiresAt: now.Add(time.Hour)}
	plan, err := Authorize(t.Context(), auth, spec, now)
	if err != nil {
		t.Fatal(err)
	}
	action, err := plan.KubernetesAction()
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := runtime.BindVerifiedEnvelope(work.WorkKey{
		InstallationID: spec.Installation, OrganizationID: spec.Organization, OperationID: work.ID{8}, TargetID: spec.Target.TargetID,
	}, spec.Target, action, work.Digest{9})
	if err != nil {
		t.Fatal(err)
	}
	prior := runtime.ID{10}
	probeFailure := errors.New("candidate did not serve")
	routes := KubernetesRoutes{
		Executor: routeExecutor{outcome: runtime.OutcomeObserved},
		Confirm:  func(context.Context, RouteSpec) error { return probeFailure },
	}
	var recoveries int
	routes.Recover = func(ctx context.Context, restored RouteSpec, revision runtime.ID) error {
		if ctx.Err() != nil || restored != spec || revision != prior {
			t.Fatalf("wrong restore: %v %v", restored, revision)
		}
		recoveries++
		return nil
	}
	if err := routes.Apply(t.Context(), auth, spec, prior, envelope); !errors.Is(err, probeFailure) || recoveries != 1 {
		t.Fatalf("failed candidate: %v, recoveries=%d", err, recoveries)
	}
	routes.Executor = routeExecutor{outcome: runtime.OutcomeRejected, err: errcode.RUN002}
	if err := routes.Apply(t.Context(), auth, spec, prior, envelope); !errors.Is(err, errcode.RUN002) || recoveries != 1 {
		t.Fatalf("rejected candidate: %v, recoveries=%d", err, recoveries)
	}
	if err := routes.Apply(t.Context(), auth, spec, prior, runtime.VerifiedEnvelope{}); !errors.Is(err, errcode.ROUTE002) {
		t.Fatalf("unbound action: %v", err)
	}
	routes.Executor = routeExecutor{outcome: runtime.OutcomeObserved}
	routes.Confirm = func(context.Context, RouteSpec) error { return nil }
	if err := routes.Apply(t.Context(), auth, spec, prior, envelope); err != nil || recoveries != 1 {
		t.Fatalf("healthy candidate: %v, recoveries=%d", err, recoveries)
	}
}

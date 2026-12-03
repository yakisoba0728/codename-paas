package routing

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

type rendererStub struct {
	runtime.RouteRenderer
	calls       []string
	diagnostics runtime.Diagnostics
	prepareErr  error
	applyErr    error
	prepared    runtime.PreparedRoute
}

func (r *rendererStub) Validate(runtime.RouteIntent, runtime.CapabilitySet) runtime.Diagnostics {
	r.calls = append(r.calls, "validate")
	return r.diagnostics
}

func (r *rendererStub) Prepare(context.Context, runtime.LastKnownRoute, runtime.RouteIntent) (runtime.PreparedRoute, error) {
	r.calls = append(r.calls, "prepare")
	return r.prepared, r.prepareErr
}

func (r *rendererStub) Apply(context.Context, runtime.VerifiedEnvelope, runtime.PreparedRoute) (runtime.RouteReceipt, error) {
	r.calls = append(r.calls, "apply")
	return runtime.RouteReceipt{Resource: r.prepared.Resource}, r.applyErr
}

type verifiedAction struct{ intent runtime.RouteIntent }

func (a verifiedAction) Kind() work.ActionKind            { return work.ActionApplyRoute }
func (a verifiedAction) Resource() runtime.ResourceRef    { return a.intent.Resource }
func (a verifiedAction) RouteIntent() runtime.RouteIntent { return a.intent }

func testEnvelope(t *testing.T, spec RouteSpec, auth authorityStub) runtime.VerifiedEnvelope {
	t.Helper()
	intent := runtime.RouteIntent{Resource: spec.Resource, Hostname: spec.Host, Backends: auth.backend.Endpoints}
	key := runtime.WorkKey{
		InstallationID: spec.Installation, OrganizationID: spec.Organization, TargetID: spec.Target.TargetID, OperationID: runtime.ID{10},
	}
	envelope, err := runtime.BindVerifiedEnvelope(key, spec.Target, verifiedAction{intent}, runtime.Digest{1})
	if err != nil {
		t.Fatal(err)
	}
	return envelope
}

func TestDockerPublication(t *testing.T) {
	spec, auth := routeFixture(time.Now())
	spec.Path, auth.backend.Path = CloudflareTunnel, CloudflareTunnel
	edge := &rendererStub{}
	tunnel := &rendererStub{prepared: runtime.PreparedRoute{Resource: spec.Resource, Digest: runtime.Digest{11}}}
	routes := NewDockerRoutes(edge, tunnel)
	envelope := testEnvelope(t, spec, auth)
	first, err := routes.Apply(t.Context(), auth, spec, DockerRouteEvidence{}, envelope)
	if err != nil || first.Route != runtime.LastKnownRoute(tunnel.prepared) || first.Ingress != CloudflareTunnel ||
		first.Certificate != Cloudflare || first.Host != spec.Host || first.ConfirmedAt.IsZero() {
		t.Fatalf("확인된 적용=%+v, 오류=%v", first, err)
	}
	if len(edge.calls) != 0 || !slices.Equal(tunnel.calls, []string{"validate", "prepare", "apply"}) {
		t.Fatalf("적용 단계 edge=%v, tunnel=%v", edge.calls, tunnel.calls)
	}
	again, err := routes.Apply(t.Context(), auth, spec, first, envelope)
	if err != nil || again != first {
		t.Fatalf("재시도 결과=%+v, 오류=%v", again, err)
	}
}

func TestDockerPublicationFailure(t *testing.T) {
	spec, auth := routeFixture(time.Now())
	oldRef := spec.Resource
	oldRef.Generation--
	last := DockerRouteEvidence{Route: runtime.LastKnownRoute{Resource: oldRef, Digest: runtime.Digest{12}}, Ingress: DirectEdge}
	envelope := testEnvelope(t, spec, auth)
	failure := errors.New("candidate failed")
	tests := []struct {
		name     string
		renderer rendererStub
		calls    []string
		cause    error
	}{
		{"validate", rendererStub{diagnostics: runtime.Diagnostics{{Field: "backend"}}}, []string{"validate"}, errcode.ROUTE002},
		{"prepare", rendererStub{prepareErr: failure}, []string{"validate", "prepare"}, failure},
		{"apply", rendererStub{applyErr: failure}, []string{"validate", "prepare", "apply"}, failure},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := tc.renderer
			routes := NewDockerRoutes(&r, nil)
			got, err := routes.Apply(t.Context(), auth, spec, last, envelope)
			if got != last || !errors.Is(err, errcode.ROUTE002) || !errors.Is(err, tc.cause) || !slices.Equal(r.calls, tc.calls) {
				t.Fatalf("실패 처리=%+v, 단계=%v, 오류=%v", got, r.calls, err)
			}
		})
	}
}

func TestDockerPublicationRejectsUnboundIngressAndWork(t *testing.T) {
	spec, auth := routeFixture(time.Now())
	r := &rendererStub{}
	routes := NewDockerRoutes(r, r)
	old := DockerRouteEvidence{Route: runtime.LastKnownRoute{Resource: spec.Resource}, Ingress: CloudflareTunnel}
	if got, err := routes.Apply(t.Context(), auth, spec, old, runtime.VerifiedEnvelope{}); got != old || !errors.Is(err, runtime.ErrUnsupported) {
		t.Fatalf("검증되지 않은 진입 경로 전환=%+v, 오류=%v", got, err)
	}
	foreign := spec
	foreign.Organization = runtime.ID{99}
	envelope := testEnvelope(t, foreign, auth)
	if _, err := routes.Apply(t.Context(), auth, spec, DockerRouteEvidence{}, envelope); !errors.Is(err, errcode.ROUTE002) {
		t.Fatalf("타 조직의 서명 작업 수락: %v", err)
	}
	if len(r.calls) != 0 {
		t.Fatalf("거부한 후보의 실행기 호출=%v", r.calls)
	}
}

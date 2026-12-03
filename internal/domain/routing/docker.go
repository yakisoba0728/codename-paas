package routing

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

type DockerRouteEvidence struct {
	Route       runtime.LastKnownRoute
	Host        runtime.ApprovedHostname
	Ingress     IngressPath
	Certificate CertificateOwner
	ConfirmedAt time.Time
}

// DockerRoutes binds separate renderers and their data-plane probes to the
// public and connector ingress. All changes to those stores use this entry point.
type DockerRoutes struct {
	direct runtime.RouteRenderer
	tunnel runtime.RouteRenderer
	mu     sync.Mutex
}

func NewDockerRoutes(direct, tunnel runtime.RouteRenderer) *DockerRoutes {
	return &DockerRoutes{direct: direct, tunnel: tunnel}
}

type dockerAction interface {
	RouteIntent() runtime.RouteIntent
}

// Apply rechecks authority, then delegates atomic publish and probe-triggered
// restoration to the renderer. Last comes from the durable publication record.
func (r *DockerRoutes) Apply(ctx context.Context, authority Authority, spec RouteSpec, last DockerRouteEvidence, envelope runtime.VerifiedEnvelope) (DockerRouteEvidence, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	plan, err := Authorize(ctx, authority, spec, time.Now())
	if err != nil {
		return last, err
	}
	renderer, err := r.renderer(plan, last)
	if err != nil {
		return last, err
	}
	intent, err := plan.verifiedIntent(envelope)
	if err != nil {
		return last, err
	}
	if len(renderer.Validate(intent, plan.backend.Capabilities)) != 0 {
		return last, errcode.ROUTE002
	}
	prepared, err := renderer.Prepare(ctx, last.Route, intent)
	if err != nil {
		return last, errcode.New(errcode.ROUTE002, err)
	}
	if _, err := renderer.Apply(ctx, envelope, prepared); err != nil {
		return last, errcode.New(errcode.ROUTE002, err)
	}
	if runtime.LastKnownRoute(prepared) == last.Route {
		return last, nil
	}
	return DockerRouteEvidence{
		Route: runtime.LastKnownRoute(prepared), Host: spec.Host, Ingress: spec.Path,
		Certificate: plan.owner, ConfirmedAt: time.Now().UTC(),
	}, nil
}

func (r *DockerRoutes) renderer(plan RoutePlan, last DockerRouteEvidence) (runtime.RouteRenderer, error) {
	if plan.spec.Target.Kind != work.RuntimeDocker {
		return nil, runtime.ErrUnsupported
	}
	if last != (DockerRouteEvidence{}) && (last.Route.Resource.ID != plan.spec.Resource.ID || last.Ingress != plan.spec.Path) {
		return nil, runtime.ErrUnsupported
	}
	var renderer runtime.RouteRenderer
	switch plan.spec.Path {
	case DirectEdge:
		renderer = r.direct
	case CloudflareTunnel:
		renderer = r.tunnel
	case Tailnet, Local, PrivateLAN:
		return nil, runtime.ErrUnsupported
	}
	if renderer == nil {
		return nil, runtime.ErrUnsupported
	}
	return renderer, nil
}

func (p RoutePlan) DockerIntent() (runtime.RouteIntent, error) {
	if p.owner != TraefikACME && p.owner != Cloudflare {
		return runtime.RouteIntent{}, runtime.ErrUnsupported
	}
	return runtime.RouteIntent{
		Resource: p.spec.Resource, Hostname: p.spec.Host, Backends: slices.Clone(p.backend.Endpoints),
	}, nil
}

func (p RoutePlan) verifiedIntent(envelope runtime.VerifiedEnvelope) (runtime.RouteIntent, error) {
	action, ok := envelope.Action().(dockerAction)
	if !ok || envelope.Action().Kind() != work.ActionApplyRoute ||
		envelope.Key().InstallationID != p.spec.Installation || envelope.Key().OrganizationID != p.spec.Organization ||
		envelope.Target() != p.spec.Target || envelope.Action().Resource() != p.spec.Resource {
		return runtime.RouteIntent{}, errcode.ROUTE002
	}
	intent := action.RouteIntent()
	if intent.Resource != p.spec.Resource || intent.Hostname != p.spec.Host ||
		!slices.Equal(intent.Backends, p.backend.Endpoints) {
		return runtime.RouteIntent{}, errcode.ROUTE002
	}
	return intent, nil
}

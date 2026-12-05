package kubernetes

import (
	"context"
	"maps"
	"math"
	"slices"
	"strings"

	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	gateway "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

// backendKey records the placement whose stable Service an owned HTTPRoute
// selects. Rollouts list routes by it; the route resource remains the owner.
const backendKey = domain + "backend"

// servingRoute is an owned HTTPRoute that selects a stable Service. A SHIFT
// confirms every such route and never writes it (D-029 supplement).
type servingRoute struct {
	stamp    meta.ObjectMeta
	host     runtime.ApprovedHostname
	portName string
}

// applyRoute writes or deletes the route resource's HTTPRoute. The parent is
// the signed Gateway listener and the port is resolved by name on the stable
// Service of the signed placement.
func (e *Executor) applyRoute(ctx context.Context, spec runtime.KubernetesRouteSpec) error {
	stamp := e.metadata(spec.Ref)
	if spec.Remove {
		return e.removeRoute(ctx, stamp)
	}
	backend, port, err := e.routeBackend(ctx, spec.Placement, spec.PortName)
	if err != nil {
		return err
	}
	routes := e.gateway.HTTPRoutes(e.config.Namespace)
	current, exists, err := readOwned(ctx, routes, stamp)
	if err != nil {
		return err
	}
	if err := applyObject(ctx, routes, httpRoute(stamp, spec, backend.Name, port), current, exists); err != nil {
		return err
	}
	return e.confirmRoute(ctx, stamp, spec, backend)
}

func (e *Executor) removeRoute(ctx context.Context, stamp meta.ObjectMeta) error {
	routes := e.gateway.HTTPRoutes(e.config.Namespace)
	current, exists, err := readOwned(ctx, routes, stamp)
	if err != nil || !exists {
		return err
	}
	err = routes.Delete(ctx, current.Name, meta.DeleteOptions{
		Preconditions: &meta.Preconditions{UID: &current.UID, ResourceVersion: &current.ResourceVersion},
	})
	if apierrors.IsNotFound(err) {
		return nil
	}
	return err
}

// routeBackend finds the placement's stable Service by its ownership stamp. A
// missing Service or one before its first binding is unavailable (E-RUN-002);
// a port name the Service does not serve is invalid (E-REQ-006).
func (e *Executor) routeBackend(ctx context.Context, placement runtime.ID, portName string) (*core.Service, int32, error) {
	stamp := e.metadata(runtime.ResourceRef{ID: placement})
	backend, err := e.kube.CoreV1().Services(e.config.Namespace).Get(ctx, stamp.Name, meta.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, 0, ErrBackend
	}
	if err != nil {
		return nil, 0, err
	}
	if _, err := ownedStamp(backend, &stamp); err != nil || backend.DeletionTimestamp != nil || !allowedService(&backend.Spec) ||
		backend.Annotations[initialBindingKey] != "" || !validSelector(placement, backend.Spec.Selector, stamp.Labels) {
		return nil, 0, ErrBackend
	}
	for _, port := range backend.Spec.Ports {
		if port.Name == portName && port.Port > 0 && port.Port <= 65535 {
			return backend, port.Port, nil
		}
	}
	return nil, 0, errcode.REQ006
}

func httpRoute(stamp meta.ObjectMeta, spec runtime.KubernetesRouteSpec, service string, port int32) *gateway.HTTPRoute {
	stamp.Labels = maps.Clone(stamp.Labels)
	stamp.Labels[backendKey] = spec.Placement.String()
	return &gateway.HTTPRoute{
		TypeMeta:   meta.TypeMeta{APIVersion: gateway.GroupVersion.String(), Kind: "HTTPRoute"},
		ObjectMeta: stamp,
		Spec: gateway.HTTPRouteSpec{
			CommonRouteSpec: gateway.CommonRouteSpec{ParentRefs: []gateway.ParentReference{{
				Name:        gateway.ObjectName(spec.Parent.Name),
				Namespace:   new(gateway.Namespace(spec.Parent.Namespace)),
				SectionName: new(gateway.SectionName(spec.Parent.Listener)),
			}}},
			Hostnames: []gateway.Hostname{gateway.Hostname(spec.Hostname)},
			Rules: []gateway.HTTPRouteRule{{BackendRefs: []gateway.HTTPBackendRef{{
				BackendRef: gateway.BackendRef{BackendObjectReference: gateway.BackendObjectReference{
					Name: gateway.ObjectName(service), Port: new(gateway.PortNumber(port)),
				}},
			}}}},
		},
	}
}

// confirmRoute waits until the controller accepts the current route generation
// on the signed listener, the Gateway stays programmed and the host serves the
// stable Service's ready revision.
func (e *Executor) confirmRoute(ctx context.Context, stamp meta.ObjectMeta, spec runtime.KubernetesRouteSpec, backend *core.Service) error {
	route := servingRoute{stamp: stamp, host: spec.Hostname, portName: spec.PortName}
	err := e.waitRollout(ctx, func(ctx context.Context) (bool, error) {
		routed, err := e.currentRoute(ctx, backend, route)
		if err != nil || !routed {
			return false, err
		}
		if e.config.Probe == nil {
			return true, nil
		}
		revision, err := work.ParseID(backend.Spec.Selector[revisionKey])
		if err != nil {
			return false, ErrBackend
		}
		// As activeRevision does, the selected revision decides ownership
		// whatever stamp a later restart wrote.
		stamp := e.metadata(runtime.ResourceRef{ID: spec.Placement, Generation: math.MaxUint64, Fence: math.MaxUint64})
		deployment, err := e.revisionDeployment(ctx, stamp, revision)
		if err != nil || deployment == nil || deployment.Spec.Replicas == nil {
			return false, err
		}
		// The probe expects the stamp the serving Deployment carries, as Observe does.
		resource, err := ownedStamp(deployment, &stamp)
		if err != nil {
			return false, err
		}
		expected := runtime.ExpectedService{Resource: resource, Revision: revision, Path: "/"}
		return retryServing(e.serving(ctx, backend, deploymentTarget(deployment, *deployment.Spec.Replicas), spec.Hostname, expected))
	})
	if err != nil {
		return errcode.New(errcode.RUN002, err)
	}
	return nil
}

// ownedRoutes lists the HTTPRoutes owned by route resources that select the
// placement's stable Service. Each route's port must still be one of ports.
func (e *Executor) ownedRoutes(ctx context.Context, service string, placement runtime.ID, ports []core.ServicePort) ([]servingRoute, error) {
	if e.config.Profile != runtime.ProfileGateway {
		return nil, nil
	}
	base := e.metadata(runtime.ResourceRef{})
	delete(base.Labels, domain+"resource")
	selector := maps.Clone(base.Labels)
	selector[backendKey] = placement.String()
	list, err := e.gateway.HTTPRoutes(e.config.Namespace).List(ctx, meta.ListOptions{
		LabelSelector: labels.SelectorFromSet(selector).String(), Limit: 256,
	})
	if err != nil {
		return nil, err
	}
	if list.Continue != "" || len(list.Items) > 256 {
		return nil, ErrBackend
	}
	var routes []servingRoute
	for i := range list.Items {
		item := &list.Items[i]
		ref, err := ownedStamp(item, &base)
		if err != nil {
			return nil, err
		}
		if item.DeletionTimestamp != nil {
			continue
		}
		if len(item.Spec.Hostnames) != 1 || len(item.Spec.Rules) != 1 || len(item.Spec.Rules[0].BackendRefs) != 1 {
			return nil, ErrBackend
		}
		backend := item.Spec.Rules[0].BackendRefs[0]
		if string(backend.Name) != service || backend.Port == nil {
			return nil, ErrBackend
		}
		index := slices.IndexFunc(ports, func(port core.ServicePort) bool { return port.Port == int32(*backend.Port) })
		if index < 0 {
			return nil, errcode.REQ006
		}
		routes = append(routes, servingRoute{stamp: e.metadata(ref), host: runtime.ApprovedHostname(item.Spec.Hostnames[0]),
			portName: ports[index].Name})
	}
	slices.SortFunc(routes, func(a, b servingRoute) int { return strings.Compare(a.stamp.Name, b.stamp.Name) })
	return routes, nil
}

// routeOnService reports whether the route still selects active at the
// number the Service serves for the route's port name.
func (e *Executor) routeOnService(ctx context.Context, active *core.Service, route servingRoute) bool {
	current, exists, err := readOwned(ctx, e.gateway.HTTPRoutes(e.config.Namespace), route.stamp)
	if err != nil || !exists || len(current.Spec.Hostnames) != 1 || string(current.Spec.Hostnames[0]) != string(route.host) ||
		len(current.Spec.Rules) != 1 || len(current.Spec.Rules[0].BackendRefs) != 1 {
		return false
	}
	ref := current.Spec.Rules[0].BackendRefs[0]
	return ref.Namespace == nil && string(ref.Name) == active.Name && ref.Port != nil &&
		slices.ContainsFunc(active.Spec.Ports, func(port core.ServicePort) bool {
			return port.Name == route.portName && port.Port == int32(*ref.Port)
		})
}

// GatewayParent is the approved Gateway listener of this connector. Signed
// routes name it; the binder refuses any other.
func (e *Executor) GatewayParent() runtime.KubernetesGatewayParent {
	return runtime.KubernetesGatewayParent{Name: e.config.GatewayName, Namespace: e.config.GatewayNamespace, Listener: e.config.Listener}
}

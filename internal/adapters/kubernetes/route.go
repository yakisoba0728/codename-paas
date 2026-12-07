package kubernetes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
	"time"

	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	kuberuntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	gateway "sigs.k8s.io/gateway-api/apis/v1"
	gatewayclient "sigs.k8s.io/gateway-api/pkg/client/clientset/versioned/typed/apis/v1"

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

// routeStart is the owned HTTPRoute an Apply read before its first write. A
// write that loses to the Gateway controller's status write is retried, and the
// retry reads the HTTPRoute the earlier attempt created, so the restore keeps
// this first read as the starting state (R-KR12).
type routeStart struct {
	read     bool
	previous *gateway.HTTPRoute
}

// applyRoute writes or deletes the route resource's HTTPRoute. The parent is
// the signed Gateway listener and the port is resolved by name on the stable
// Service of the signed placement. start is shared by the attempts of one
// Apply.
func (e *Executor) applyRoute(ctx context.Context, spec runtime.KubernetesRouteSpec, start *routeStart) error {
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
	if !start.read {
		start.read = true
		if exists {
			start.previous = current.DeepCopy()
		}
	}
	written, err := writeObject(ctx, routes, httpRoute(stamp, spec, backend.Name, port), current, exists)
	if err != nil {
		return err
	}
	confirming, cancel := confirmContext(ctx)
	err = e.confirmRoute(confirming, stamp, spec, backend)
	cancel()
	if err == nil {
		return nil
	}
	return e.restoreRoute(ctx, start.previous, written, err)
}

// routeRestoreTime is the end of the Apply deadline kept for restoring the
// HTTPRoute after a failed confirmation (R-KR12).
const routeRestoreTime = 5 * time.Second

// confirmContext ends the route confirmation routeRestoreTime before the
// Apply deadline.
func confirmContext(ctx context.Context) (context.Context, context.CancelFunc) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return context.WithCancel(ctx)
	}
	return context.WithDeadline(ctx, deadline.Add(-routeRestoreTime))
}

// restoreContext survives the caller's cancellation, as a SHIFT restore does,
// but ends at the Apply deadline, or routeRestoreTime from now without one.
func restoreContext(ctx context.Context) (context.Context, context.CancelFunc) {
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(routeRestoreTime)
	}
	return context.WithDeadline(context.WithoutCancel(ctx), deadline)
}

// restoreRoute is R-KR12: after a failed confirmation the Apply puts back the
// owned HTTPRoute it read before writing, or deletes the one it created. Only
// a restore read back as the starting state leaves no effect (E-ROUTE-002);
// any other outcome is unknown (E-WORK-002). The restore error never wraps a
// Kubernetes conflict, so applyVerified does not write the route again.
func (e *Executor) restoreRoute(caller context.Context, previous, written *gateway.HTTPRoute, failed error) error {
	ctx, cancel := restoreContext(caller)
	defer cancel()
	routes := e.gateway.HTTPRoutes(e.config.Namespace)
	var undone error
	for range 5 {
		if undone = undoRoute(ctx, routes, previous, written); !apierrors.IsConflict(undone) {
			break
		}
	}
	if undone != nil {
		return errcode.New(errcode.WORK002, fmt.Errorf("restore the HTTPRoute after %w: %s", failed, undone.Error()))
	}
	current, err := routes.Get(ctx, written.Name, meta.GetOptions{})
	if apierrors.IsNotFound(err) {
		current, err = nil, nil
	}
	if err != nil || !restoredRoute(previous, written, current) {
		return errcode.New(errcode.WORK002, fmt.Errorf("the restored HTTPRoute after %w does not match its starting state", failed))
	}
	return errcode.New(errcode.ROUTE002, failed)
}

// errRouteChanged is a route another writer changed after this Apply wrote it.
var errRouteChanged = errors.New("the HTTPRoute changed after this Apply wrote it")

// undoRoute applies the previous HTTPRoute's spec, labels and annotations,
// generation and fence marks included, or deletes the HTTPRoute this Apply
// created. It first reads the route: the Gateway controller writes its status,
// which changes the resourceVersion, so only the same UID, metadata
// generation, labels and annotations as written show that nobody else changed
// it. The write is preconditioned on the version read, and both writes use
// verbs the connector Role grants. This is the one write that may lower the
// route's generation.
func undoRoute(ctx context.Context, routes gatewayclient.HTTPRouteInterface, previous, written *gateway.HTTPRoute) error {
	current, err := routes.Get(ctx, written.Name, meta.GetOptions{})
	if apierrors.IsNotFound(err) && previous == nil {
		return nil
	}
	if err != nil {
		return err
	}
	if current.UID != written.UID || current.Generation != written.Generation || current.DeletionTimestamp != nil ||
		!maps.Equal(current.Labels, written.Labels) || !maps.Equal(current.Annotations, written.Annotations) {
		return errRouteChanged
	}
	if previous == nil {
		err := routes.Delete(ctx, written.Name, meta.DeleteOptions{
			Preconditions: &meta.Preconditions{UID: &current.UID, ResourceVersion: &current.ResourceVersion},
		})
		if apierrors.IsNotFound(err) {
			return nil
		}
		return err
	}
	restore := &gateway.HTTPRoute{
		TypeMeta: meta.TypeMeta{APIVersion: gateway.GroupVersion.String(), Kind: "HTTPRoute"},
		ObjectMeta: meta.ObjectMeta{Name: previous.Name, Namespace: previous.Namespace, Labels: previous.Labels,
			Annotations: previous.Annotations, ResourceVersion: current.ResourceVersion},
		Spec: previous.Spec,
	}
	fields, err := kuberuntime.DefaultUnstructuredConverter.ToUnstructured(restore)
	if err != nil {
		return err
	}
	delete(fields, "status")
	payload, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	_, err = routes.Patch(ctx, restore.Name, types.ApplyPatchType, payload, meta.PatchOptions{FieldManager: manager})
	return err
}

// restoredRoute reports whether current is the HTTPRoute the Apply started
// from: absent if it created one, or the previous object's spec, labels and
// annotations.
func restoredRoute(previous, written, current *gateway.HTTPRoute) bool {
	if previous == nil || current == nil {
		return previous == nil && current == nil
	}
	return current.UID == written.UID && current.DeletionTimestamp == nil && equality.Semantic.DeepEqual(current.Spec, previous.Spec) &&
		maps.Equal(current.Labels, previous.Labels) && maps.Equal(current.Annotations, previous.Annotations)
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
	backend, err := e.stableService(ctx, placement)
	if err != nil {
		return nil, 0, err
	}
	for _, port := range backend.Spec.Ports {
		if port.Name == portName && port.Port > 0 && port.Port <= 65535 {
			return backend, port.Port, nil
		}
	}
	return nil, 0, errcode.REQ006
}

// stableService is the placement's owned stable Service after its first
// binding; any other state is unavailable (ErrBackend).
func (e *Executor) stableService(ctx context.Context, placement runtime.ID) (*core.Service, error) {
	stamp := e.metadata(runtime.ResourceRef{ID: placement})
	backend, err := e.kube.CoreV1().Services(e.config.Namespace).Get(ctx, stamp.Name, meta.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, ErrBackend
	}
	if err != nil {
		return nil, err
	}
	if _, err := ownedStamp(backend, &stamp); err != nil || backend.DeletionTimestamp != nil || !allowedService(&backend.Spec) ||
		backend.Annotations[initialBindingKey] != "" || !validSelector(placement, backend.Spec.Selector, stamp.Labels) {
		return nil, ErrBackend
	}
	return backend, nil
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
		return retryServing(e.routeServing(ctx, backend, spec.Placement, spec.Hostname))
	})
	if err != nil {
		return errcode.New(errcode.RUN002, err)
	}
	return nil
}

// routeServing probes host through the stable Service for the revision its
// selector names.
func (e *Executor) routeServing(ctx context.Context, backend *core.Service, placement runtime.ID, host runtime.ApprovedHostname) (bool, error) {
	ready, _, err := e.routeServingCertificate(ctx, backend, placement, host)
	return ready, err
}

// routeServingCertificate is routeServing that also returns the leaf the host probe verified.
func (e *Executor) routeServingCertificate(ctx context.Context, backend *core.Service, placement runtime.ID,
	host runtime.ApprovedHostname) (bool, *runtime.ServingCertificate, error) {
	revision, err := work.ParseID(backend.Spec.Selector[revisionKey])
	if err != nil {
		return false, nil, ErrBackend
	}
	// As activeRevision does, the selected revision decides ownership
	// whatever stamp a later restart wrote.
	stamp := e.metadata(runtime.ResourceRef{ID: placement, Generation: math.MaxUint64, Fence: math.MaxUint64})
	deployment, err := e.revisionDeployment(ctx, stamp, revision)
	if err != nil || deployment == nil || deployment.Spec.Replicas == nil {
		return false, nil, err
	}
	// The probe expects the stamp the serving Deployment carries, as Observe does.
	resource, err := ownedStamp(deployment, &stamp)
	if err != nil {
		return false, nil, err
	}
	expected := runtime.ExpectedService{Resource: resource, Revision: revision, Path: "/"}
	return e.servingCertificate(ctx, backend, deploymentTarget(deployment, *deployment.Spec.Replicas), host, expected)
}

// routeResource reads the HTTPRoute a route resource owns. Only a Gateway
// connector issues routes.
func (e *Executor) routeResource(ctx context.Context, stamp meta.ObjectMeta) (*gateway.HTTPRoute, runtime.ResourceRef, error) {
	if e.config.Profile != runtime.ProfileGateway {
		return nil, runtime.ResourceRef{}, nil
	}
	route, err := e.gateway.HTTPRoutes(e.config.Namespace).Get(ctx, stamp.Name, meta.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, runtime.ResourceRef{}, nil
	}
	if err != nil {
		return nil, runtime.ResourceRef{}, err
	}
	ref, err := ownedStamp(route, &stamp)
	if err != nil {
		return nil, runtime.ResourceRef{}, err
	}
	return route, ref, nil
}

// observeRouteResource reports a route resource from its own HTTPRoute
// (R-KR6): the current generation's parent conditions on the signed listener,
// the Gateway programmed and the host probed through the stable Service. A
// Kubernetes route carries no transition evidence and, without managed DNS,
// no address evidence.
func (e *Executor) observeRouteResource(ctx context.Context, route *gateway.HTTPRoute, ref runtime.ResourceRef, observation *runtime.Observation) error {
	observation.Resource = ref
	observation.Edge = &runtime.RouteObservation{Resource: ref}
	observation.ObservedAt = time.Now().UTC()
	capabilities := &observation.Kubernetes.Capabilities
	// Capability diagnostics include a Gateway that is not programmed.
	if route.DeletionTimestamp != nil || len(capabilities.Diagnostics) != 0 || len(route.Spec.Hostnames) != 1 || !e.routeAccepted(route) {
		return nil
	}
	host := runtime.ApprovedHostname(route.Spec.Hostnames[0])
	if !runtime.ValidKubernetesHostname(host) {
		return nil
	}
	if !capabilities.AllowsKubernetesHostname(host) {
		unverified(capabilities, "gateway_hostname")
		observation.Conditions = append(observation.Conditions, work.ResourceIsolationDegraded)
		return nil
	}
	placement, err := work.ParseID(route.Labels[backendKey])
	if err != nil {
		return ErrForeignResource
	}
	backend, err := e.stableService(ctx, placement)
	if errors.Is(err, ErrBackend) || err == nil && !routeTargetsService(route, backend) || e.config.Probe == nil {
		return nil
	}
	if err != nil {
		return err
	}
	ready, served, err := e.routeServingCertificate(ctx, backend, placement, host)
	if err != nil || !ready {
		return err
	}
	observation.Ready = true
	observation.Conditions = append(observation.Conditions, work.ResourceServing)
	observation.Edge.ReadyAt = observation.ObservedAt
	observation.Edge.Certificate = served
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

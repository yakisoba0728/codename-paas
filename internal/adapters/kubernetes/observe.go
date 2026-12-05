package kubernetes

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	gateway "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

func (e *Executor) Observe(ctx context.Context, target runtime.TargetRef, ref runtime.ResourceRef) (runtime.Observation, error) {
	capabilities, gw, err := e.capabilities(ctx, target, true)
	if target != e.config.Target {
		return runtime.Observation{}, err
	}
	observation := runtime.Observation{Target: target, Resource: runtime.ResourceRef{ID: ref.ID}, Kubernetes: &runtime.KubernetesObservation{Capabilities: capabilities}, ObservedAt: time.Now().UTC()}
	if len(capabilities.Diagnostics) > 0 {
		observation.Conditions = []work.ResourceCondition{work.ResourceIsolationDegraded}
	}
	if err != nil {
		return observation, err
	}
	stamp := e.metadata(ref)
	backend, deployment, err := e.activeRevision(ctx, stamp)
	if err != nil {
		return observation, err
	}
	if deployment == nil {
		err = e.observeWithoutRevision(ctx, stamp, backend == nil, &observation)
		return observation, err
	}
	observation.Resource, err = ownedStamp(deployment, &stamp)
	if err != nil || deployment.DeletionTimestamp != nil {
		return observation, err
	}
	observation.RevisionID, err = work.ParseID(deployment.Annotations[revisionKey])
	if err != nil {
		return observation, errcode.New(errcode.RUN002, err)
	}
	if containers := deployment.Spec.Template.Spec.Containers; len(containers) == 1 && containers[0].ReadinessProbe != nil {
		observation.Kubernetes.WeakHealthCheck = containers[0].ReadinessProbe.TCPSocket != nil
	}
	if backend != nil {
		observation.Kubernetes.ServicePorts = observedServicePorts(backend.Spec.Ports)
	}
	err = e.observeServing(ctx, ref.ID, stamp, capabilities, gw, backend, deployment, &observation)
	return observation, err
}

// observeWithoutRevision reports a resource with no serving revision. A route
// resource is observed as a route (R-KR6); anything else is missing.
func (e *Executor) observeWithoutRevision(ctx context.Context, stamp meta.ObjectMeta, noService bool, observation *runtime.Observation) error {
	if noService {
		route, owner, err := e.routeResource(ctx, stamp)
		if err != nil {
			return err
		}
		if route != nil {
			return e.observeRouteResource(ctx, route, owner, observation)
		}
	}
	observation.Conditions = append(observation.Conditions, work.ResourceMissing)
	return nil
}

// observeServing reports a ready revision and, when the stable Service serves
// it, the conditions of the HTTPRoutes the connector owns for it.
func (e *Executor) observeServing(ctx context.Context, resource work.ID, stamp meta.ObjectMeta, capabilities runtime.CapabilitySet,
	gw *gateway.Gateway, backend *core.Service, deployment *apps.Deployment, observation *runtime.Observation) error {
	if !deploymentReady(deployment) {
		return nil
	}
	observation.Conditions = append(observation.Conditions, work.ResourceReady)
	if backend == nil {
		observation.Ready = len(portsForDeployment(deployment)) == 0 && len(capabilities.Diagnostics) == 0
		return nil
	}
	if len(capabilities.Diagnostics) != 0 || backend.Annotations[switchKey] != "" {
		return nil
	}
	if _, err := ownedStamp(backend, &stamp); err != nil {
		return err
	}
	routes, err := e.ownedRoutes(ctx, backend.Name, resource, backend.Spec.Ports)
	if err != nil || len(routes) == 0 {
		return err
	}
	return e.observeRoutes(ctx, routes, gw, backend, deployment, observation)
}

func observedServicePorts(ports []core.ServicePort) []runtime.KubernetesPort {
	var result []runtime.KubernetesPort
	for _, port := range ports {
		if port.Port > 0 && port.Port <= 65535 {
			result = append(result, runtime.KubernetesPort{Name: port.Name, Port: uint16(port.Port)})
		}
	}
	return result
}

func (e *Executor) activeRevision(ctx context.Context, stamp meta.ObjectMeta) (*core.Service, *apps.Deployment, error) {
	backend, err := e.kube.CoreV1().Services(e.config.Namespace).Get(ctx, stamp.Name, meta.GetOptions{})
	if apierrors.IsNotFound(err) {
		deployment, err := e.activeWorker(ctx, stamp)
		return nil, deployment, err
	}
	if err != nil {
		return nil, nil, err
	}
	ref, err := ownedStamp(backend, &stamp)
	if err != nil {
		return nil, nil, err
	}
	if backend.Annotations[initialBindingKey] != "" {
		// No revision is active until the first binding serves.
		return backend, nil, nil
	}
	revisionLabel := backend.Spec.Selector[revisionKey]
	if revisionLabel == "" {
		deployment, found, err := readOwned(ctx, e.kube.AppsV1().Deployments(e.config.Namespace), e.metadata(ref))
		if !found || err != nil {
			return backend, nil, err
		}
		return backend, deployment, nil
	}
	id, err := work.ParseID(revisionLabel)
	if err != nil {
		return nil, nil, ErrForeignResource
	}
	// A restart advances the active Deployment's stamp while the Service retains
	// its last cutover stamp. The selected revision still determines ownership.
	ref.Generation, ref.Fence = math.MaxUint64, math.MaxUint64
	deployment, err := e.revisionDeployment(ctx, e.metadata(ref), id)
	return backend, deployment, err
}

func deploymentReady(deployment *apps.Deployment) bool {
	status, replicas := deployment.Status, deployment.Spec.Replicas
	return replicas != nil && *replicas > 0 && status.ObservedGeneration == deployment.Generation &&
		status.Replicas == *replicas && status.ReadyReplicas == *replicas && status.UpdatedReplicas == *replicas && status.AvailableReplicas == *replicas
}

// observeRoutes reports the placement serving only when every owned route is
// accepted on the listener, inside the listener hostname and probed.
func (e *Executor) observeRoutes(ctx context.Context, routes []servingRoute, gw *gateway.Gateway, backend *core.Service, deployment *apps.Deployment, observation *runtime.Observation) error {
	served := true
	for _, route := range routes {
		host, addresses, err := e.routeStatus(ctx, route.stamp, gw, backend)
		if err != nil || host != route.host || !runtime.ValidKubernetesHostname(host) {
			return err
		}
		if capabilities := &observation.Kubernetes.Capabilities; !capabilities.AllowsKubernetesHostname(host) {
			unverified(capabilities, "gateway_hostname")
			observation.Conditions = append(observation.Conditions, work.ResourceIsolationDegraded)
			return nil
		}
		if observation.RouteAddress == nil {
			observation.RouteAddress = addresses
		}
		if e.config.Probe == nil {
			served = false
			continue
		}
		ready, err := e.serving(ctx, backend, deploymentTarget(deployment, *deployment.Spec.Replicas), host, runtime.ExpectedService{Resource: observation.Resource, Revision: observation.RevisionID, Path: "/"})
		if err != nil {
			return err
		}
		served = served && ready
	}
	observation.ObservedAt = time.Now().UTC()
	if served {
		observation.Ready = true
		observation.Conditions = append(observation.Conditions, work.ResourceServing)
	}
	return nil
}

func (e *Executor) routeStatus(ctx context.Context, stamp meta.ObjectMeta, gw *gateway.Gateway, service *core.Service) (runtime.ApprovedHostname, *runtime.RouteAddressEvidence, error) {
	if e.config.Profile == runtime.ProfileIngress {
		ingress, exists, err := readOwned(ctx, e.kube.NetworkingV1().Ingresses(e.config.Namespace), stamp)
		if err != nil || !exists || len(ingress.Spec.Rules) != 1 ||
			ingress.Spec.IngressClassName == nil || *ingress.Spec.IngressClassName != e.config.Class {
			return "", nil, err
		}
		rule := ingress.Spec.Rules[0]
		if rule.HTTP == nil || len(rule.HTTP.Paths) != 1 || rule.HTTP.Paths[0].Backend.Service == nil {
			return "", nil, nil
		}
		backend := rule.HTTP.Paths[0].Backend.Service
		if backend.Name != service.Name || !servesPort(service, backend.Port.Number) {
			return "", nil, nil
		}
		return runtime.ApprovedHostname(rule.Host), ingressAddresses(ingress), nil
	}
	route, exists, err := readOwned(ctx, e.gateway.HTTPRoutes(e.config.Namespace), stamp)
	if err != nil || !exists || len(route.Spec.Hostnames) != 1 || !e.routeAccepted(route) || !routeTargetsService(route, service) {
		return "", nil, err
	}
	return runtime.ApprovedHostname(route.Spec.Hostnames[0]), gatewayAddresses(gw), nil
}

func routeTargetsService(route *gateway.HTTPRoute, service *core.Service) bool {
	if len(route.Spec.Rules) != 1 || len(route.Spec.Rules[0].BackendRefs) != 1 {
		return false
	}
	ref := route.Spec.Rules[0].BackendRefs[0]
	return (ref.Group == nil || *ref.Group == "") && (ref.Kind == nil || *ref.Kind == "Service") &&
		(ref.Namespace == nil || string(*ref.Namespace) == service.Namespace) && string(ref.Name) == service.Name &&
		ref.Port != nil && servesPort(service, int32(*ref.Port))
}

func servesPort(service *core.Service, port int32) bool {
	return slices.ContainsFunc(service.Spec.Ports, func(candidate core.ServicePort) bool { return port > 0 && candidate.Port == port })
}

func (e *Executor) routeAccepted(route *gateway.HTTPRoute) bool {
	return len(route.Spec.ParentRefs) == 1 && e.expectedParent(route.Spec.ParentRefs[0]) &&
		slices.ContainsFunc(route.Status.Parents, func(parent gateway.RouteParentStatus) bool {
			return string(parent.ControllerName) == e.config.Controller && e.expectedParent(parent.ParentRef) &&
				trueCondition(parent.Conditions, "Accepted", route.Generation) &&
				trueCondition(parent.Conditions, "ResolvedRefs", route.Generation)
		})
}

func (e *Executor) expectedParent(parent gateway.ParentReference) bool {
	namespace := e.config.Namespace
	if parent.Namespace != nil {
		namespace = string(*parent.Namespace)
	}
	return string(parent.Name) == e.config.GatewayName && namespace == e.config.GatewayNamespace &&
		(parent.Group == nil || *parent.Group == gateway.GroupName) &&
		(parent.Kind == nil || *parent.Kind == "Gateway") && parent.Port == nil &&
		parent.SectionName != nil && string(*parent.SectionName) == e.config.Listener
}

// ObserveCandidate reads the owned Deployment stamped by the prepared work.
func (e *Executor) ObserveCandidate(ctx context.Context, ref runtime.ResourceRef) (runtime.CandidateObservation, error) {
	stamp := e.metadata(ref)
	list, err := e.kube.AppsV1().Deployments(e.config.Namespace).List(ctx, meta.ListOptions{
		LabelSelector: labels.SelectorFromSet(stamp.Labels).String(),
	})
	if err != nil {
		return runtime.CandidateObservation{}, err
	}
	var seen runtime.CandidateObservation
	for i := range list.Items {
		item := &list.Items[i]
		owned, err := ownedStamp(item, &stamp)
		if err != nil || owned != ref {
			continue
		}
		revision, err := work.ParseID(item.Labels[revisionKey])
		if err != nil || !e.allowedCandidate(item, stamp, ref.ID, revision) || item.UID == "" ||
			item.Name != revisionDeploymentName(ref.ID, revision) || seen.Revision != (work.ID{}) {
			return runtime.CandidateObservation{}, ErrForeignResource
		}
		_, image, found := strings.Cut(item.Spec.Template.Spec.Containers[0].Image, "@sha256:")
		raw, err := hex.DecodeString(image)
		if !found || err != nil || len(raw) != len(work.Digest{}) {
			return runtime.CandidateObservation{}, ErrForeignResource
		}
		instance, ready, err := e.candidateReady(ctx, item)
		if err != nil {
			return runtime.CandidateObservation{}, err
		}
		seen = runtime.CandidateObservation{Revision: revision, Image: work.Digest(raw), Instance: instance,
			Ready: ready, ObservedAt: time.Now()}
	}
	return seen, nil
}

// candidateReady changes the instance digest if a Pod is replaced or regains
// Ready, including transitions that happened between connector polls.
func (e *Executor) candidateReady(ctx context.Context, item *apps.Deployment) (work.Digest, bool, error) {
	instance := sha256.New()
	_, _ = instance.Write([]byte(string(item.UID) + "/" + strconv.FormatInt(item.Generation, 10)))
	if item.DeletionTimestamp != nil || !deploymentReady(item) {
		return work.Digest(instance.Sum(nil)), false, nil
	}
	target := deploymentTarget(item, *item.Spec.Replicas)
	pods, err := e.readyDeploymentPods(ctx, item.Namespace, target)
	if err != nil || len(pods) != int(target.Replicas) {
		return work.Digest(instance.Sum(nil)), false, err
	}
	for _, id := range slices.Sorted(maps.Keys(pods)) {
		pod := pods[id]
		i := slices.IndexFunc(pod.Status.Conditions, func(c core.PodCondition) bool { return c.Type == core.PodReady })
		if i < 0 || pod.Status.Conditions[i].LastTransitionTime.IsZero() {
			return work.Digest(instance.Sum(nil)), false, nil
		}
		transition := pod.Status.Conditions[i].LastTransitionTime.UTC().Format(time.RFC3339Nano)
		_, _ = instance.Write([]byte("/" + string(id) + "/" + transition))
	}
	return work.Digest(instance.Sum(nil)), true, nil
}

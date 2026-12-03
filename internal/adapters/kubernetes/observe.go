package kubernetes

import (
	"context"
	"slices"
	"time"

	apps "k8s.io/api/apps/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	gateway "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

func (e *Executor) Observe(ctx context.Context, target runtime.TargetRef, ref runtime.ResourceRef) (runtime.Observation, error) {
	if target != e.config.Target {
		return runtime.Observation{}, errcode.RUN002
	}
	capabilities, gw, err := e.capabilities(ctx, target)
	observation := runtime.Observation{Target: target, Resource: runtime.ResourceRef{ID: ref.ID}, Kubernetes: &runtime.KubernetesObservation{Capabilities: capabilities}, ObservedAt: time.Now().UTC()}
	if len(capabilities.Diagnostics) > 0 {
		observation.Conditions = []work.ResourceCondition{work.ResourceIsolationDegraded}
	}
	if err != nil {
		return observation, err
	}
	stamp := e.metadata(ref)
	deployment, err := e.kube.AppsV1().Deployments(e.config.Namespace).Get(ctx, stamp.Name, meta.GetOptions{})
	if apierrors.IsNotFound(err) {
		observation.Conditions = append(observation.Conditions, work.ResourceMissing)
		return observation, nil
	}
	if err != nil {
		return observation, errcode.New(errcode.RUN002, err)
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
	if !deploymentReady(deployment) {
		return observation, err
	}
	observation.Conditions = append(observation.Conditions, work.ResourceReady)
	if len(capabilities.Diagnostics) == 0 {
		err = e.observeRoute(ctx, e.metadata(observation.Resource), gw, &observation)
	}
	return observation, err
}

func deploymentReady(deployment *apps.Deployment) bool {
	status, replicas := deployment.Status, deployment.Spec.Replicas
	return replicas != nil && *replicas > 0 && status.ObservedGeneration == deployment.Generation &&
		status.Replicas == *replicas && status.UpdatedReplicas == *replicas && status.AvailableReplicas == *replicas
}

func (e *Executor) observeRoute(ctx context.Context, stamp meta.ObjectMeta, gw *gateway.Gateway, observation *runtime.Observation) error {
	backend, exists, err := readOwned(ctx, e.kube.CoreV1().Services(e.config.Namespace), stamp)
	if err != nil || !exists || !matchesStamp(backend, stamp) {
		return err
	}
	host, addresses, err := e.routeStatus(ctx, stamp, gw)
	if err != nil || !runtime.ValidKubernetesHostname(host) {
		return err
	}
	if capabilities := &observation.Kubernetes.Capabilities; !capabilities.AllowsKubernetesHostname(host) {
		unverified(capabilities, "gateway_hostname")
		observation.Conditions = append(observation.Conditions, work.ResourceIsolationDegraded)
		return nil
	}
	observation.RouteAddress = addresses
	if e.config.Probe == nil {
		return nil
	}
	probe, err := e.config.Probe.ProbePublic(ctx, host, runtime.ExpectedService{Resource: observation.Resource, RevisionID: observation.RevisionID, Path: "/"})
	observation.ObservedAt = time.Now().UTC()
	if err == nil && probe.Reachable && probe.TLSValid && probe.StatusCode >= 200 && probe.StatusCode < 500 {
		observation.Ready = true
		observation.Conditions = append(observation.Conditions, work.ResourceServing)
	}
	return err
}

func (e *Executor) routeStatus(ctx context.Context, stamp meta.ObjectMeta, gw *gateway.Gateway) (runtime.ApprovedHostname, *runtime.RouteAddressEvidence, error) {
	if e.config.Profile == runtime.ProfileIngress {
		ingress, exists, err := readOwned(ctx, e.kube.NetworkingV1().Ingresses(e.config.Namespace), stamp)
		if err != nil || !exists || !matchesStamp(ingress, stamp) || len(ingress.Spec.Rules) != 1 ||
			ingress.Spec.IngressClassName == nil || *ingress.Spec.IngressClassName != e.config.Class {
			return "", nil, err
		}
		return runtime.ApprovedHostname(ingress.Spec.Rules[0].Host), ingressAddresses(ingress), nil
	}
	route, exists, err := readOwned(ctx, e.gateway.HTTPRoutes(e.config.Namespace), stamp)
	if err != nil || !exists || !matchesStamp(route, stamp) || len(route.Spec.Hostnames) != 1 || !e.routeAccepted(route) {
		return "", nil, err
	}
	return runtime.ApprovedHostname(route.Spec.Hostnames[0]), gatewayAddresses(gw), nil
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

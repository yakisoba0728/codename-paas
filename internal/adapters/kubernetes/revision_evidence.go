package kubernetes

import (
	"context"
	"errors"
	"maps"
	"slices"

	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	discovery "k8s.io/api/discovery/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"

	"github.com/codename-dev/codename/internal/ports/runtime"
)

const endpointsController = "endpointslice-controller.k8s.io"

type servingTarget struct {
	Name       string    `json:"name"`
	UID        types.UID `json:"uid"`
	Generation int64     `json:"generation"`
	Replicas   int32     `json:"replicas"`
}

func deploymentTarget(deployment *apps.Deployment, replicas int32) servingTarget {
	return servingTarget{Name: deployment.Name, UID: deployment.UID, Generation: deployment.Generation, Replicas: replicas}
}

func (target servingTarget) valid() bool {
	return target.Name != "" && target.UID != "" && target.Generation > 0 && target.Replicas > 0
}

func (e *Executor) serving(ctx context.Context, service *core.Service, target servingTarget, host runtime.ApprovedHostname, expect runtime.ExpectedService) (bool, error) {
	ready, _, err := e.servingCertificate(ctx, service, target, host, expect)
	return ready, err
}

// servingCertificate is serving that also returns the leaf the host probe verified for host.
func (e *Executor) servingCertificate(ctx context.Context, service *core.Service, target servingTarget, host runtime.ApprovedHostname,
	expect runtime.ExpectedService) (bool, *runtime.ServingCertificate, error) {
	before, err := e.servingPods(ctx, service, target, expect.Revision)
	if err != nil || len(before) == 0 {
		return false, nil, err
	}
	var served *runtime.ServingCertificate
	if host != "" {
		if e.config.Probe == nil {
			return false, nil, nil
		}
		result, err := e.config.Probe.ProbePublic(ctx, host, expect)
		if err != nil || !result.Reachable || !result.TLSValid || result.StatusCode < 200 || result.StatusCode >= 500 {
			return false, nil, nil
		}
		if result.Certificate != nil && result.Certificate.ServerName == host {
			served = result.Certificate
		}
	}
	after, err := e.servingPods(ctx, service, target, expect.Revision)
	if err != nil || len(before) != len(after) {
		return false, nil, err
	}
	for uid := range before {
		if after[uid] == nil {
			return false, nil, nil
		}
	}
	return true, served, nil
}

func (e *Executor) servingPods(ctx context.Context, service *core.Service, target servingTarget, revision runtime.ID) (map[types.UID]*core.Pod, error) {
	if !target.valid() || service.UID == "" || len(service.Spec.Selector) == 0 || len(service.Spec.Ports) == 0 {
		return nil, nil
	}
	pods, err := e.readyDeploymentPods(ctx, service.Namespace, target)
	if err != nil || len(pods) < int(target.Replicas) {
		return nil, err
	}
	parts, err := e.kube.DiscoveryV1().EndpointSlices(service.Namespace).List(ctx, meta.ListOptions{
		LabelSelector: labels.SelectorFromSet(labels.Set{discovery.LabelServiceName: service.Name}).String(),
	})
	if err != nil {
		return nil, err
	}
	deployment, err := e.kube.AppsV1().Deployments(service.Namespace).Get(ctx, target.Name, meta.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if deployment.UID != target.UID || deployment.Generation != target.Generation || deployment.DeletionTimestamp != nil ||
		deployment.Annotations[revisionKey] != revision.String() || !deploymentReady(deployment) ||
		!labels.SelectorFromSet(service.Spec.Selector).Matches(labels.Set(deployment.Spec.Template.Labels)) {
		return nil, nil
	}
	if ready, err := matchingReadyEndpoints(service, portsForDeployment(deployment), parts.Items, pods); err != nil || !ready {
		return nil, err
	}
	current, err := e.kube.CoreV1().Services(service.Namespace).Get(ctx, service.Name, meta.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil || current.UID != service.UID || current.ResourceVersion != service.ResourceVersion ||
		!maps.Equal(current.Spec.Selector, service.Spec.Selector) || !apiequality.Semantic.DeepEqual(current.Spec.Ports, service.Spec.Ports) {
		return nil, err
	}
	return pods, nil
}

func (e *Executor) readyDeploymentPods(ctx context.Context, namespace string, target servingTarget) (map[types.UID]*core.Pod, error) {
	sets, err := e.kube.AppsV1().ReplicaSets(namespace).List(ctx, meta.ListOptions{})
	if err != nil {
		return nil, err
	}
	controllers := make(map[types.UID]string)
	for _, set := range sets.Items {
		if set.DeletionTimestamp == nil && controlledBy(&set, apps.SchemeGroupVersion.String(), "Deployment", target.Name, target.UID) {
			controllers[set.UID] = set.Name
		}
	}
	pods, err := e.kube.CoreV1().Pods(namespace).List(ctx, meta.ListOptions{})
	if err != nil {
		return nil, err
	}
	ready := make(map[types.UID]*core.Pod)
	for i := range pods.Items {
		pod := &pods.Items[i]
		owner := meta.GetControllerOfNoCopy(pod)
		if owner != nil && controllers[owner.UID] != "" &&
			controlledBy(pod, apps.SchemeGroupVersion.String(), "ReplicaSet", controllers[owner.UID], owner.UID) && readyPod(pod) {
			ready[pod.UID] = pod
		}
	}
	return ready, nil
}

func controlledBy(object meta.Object, version, kind, name string, uid types.UID) bool {
	owner := meta.GetControllerOfNoCopy(object)
	return uid != "" && owner != nil && owner.APIVersion == version && owner.Kind == kind && owner.Name == name && owner.UID == uid
}

func readyPod(pod *core.Pod) bool {
	return pod.UID != "" && pod.DeletionTimestamp == nil && slices.ContainsFunc(pod.Status.Conditions, func(c core.PodCondition) bool {
		return c.Type == core.PodReady && c.Status == core.ConditionTrue
	})
}

func matchingReadyEndpoints(service *core.Service, deploymentPorts []core.ServicePort, parts []discovery.EndpointSlice, pods map[types.UID]*core.Pod) (bool, error) {
	observed := make(map[types.UID]bool)
	for _, part := range parts {
		if part.Labels[discovery.LabelServiceName] != service.Name || part.Labels[discovery.LabelManagedBy] != endpointsController ||
			!controlledBy(&part, "v1", "Service", service.Name, service.UID) {
			return false, ErrForeignResource
		}
		hasReady := false
		for _, endpoint := range part.Endpoints {
			if endpoint.Conditions.Ready == nil || !*endpoint.Conditions.Ready {
				continue
			}
			if !matchesEndpointPod(service.Namespace, endpoint, pods) {
				return false, nil
			}
			hasReady = true
			observed[endpoint.TargetRef.UID] = true
		}
		if hasReady && !sliceServesPorts(part.Ports, service.Spec.Ports, deploymentPorts) {
			return false, nil
		}
	}
	return len(observed) > 0 && len(observed) == len(pods), nil
}

func sliceServesPorts(actual []discovery.EndpointPort, expected, deploymentPorts []core.ServicePort) bool {
	return len(actual) == len(expected) && !slices.ContainsFunc(expected, func(port core.ServicePort) bool {
		return !slices.ContainsFunc(actual, func(endpoint discovery.EndpointPort) bool {
			return endpoint.Name != nil && *endpoint.Name == port.Name && endpoint.Port != nil &&
				*endpoint.Port == endpointTargetPort(port, deploymentPorts) && *endpoint.Port > 0
		})
	})
}

func endpointTargetPort(port core.ServicePort, deploymentPorts []core.ServicePort) int32 {
	if port.TargetPort.Type != intstr.String {
		if port.TargetPort.IntVal == 0 {
			return port.Port
		}
		return port.TargetPort.IntVal
	}
	for _, candidate := range deploymentPorts {
		if candidate.Name == port.TargetPort.StrVal {
			return candidate.Port
		}
	}
	return 0
}

func retryServing(ready bool, err error) (bool, error) {
	// Old ownership evidence can outlive the selector update.
	if errors.Is(err, ErrForeignResource) {
		return false, nil
	}
	return ready, err
}

func matchesEndpointPod(namespace string, endpoint discovery.Endpoint, pods map[types.UID]*core.Pod) bool {
	ref := endpoint.TargetRef
	if ref == nil || ref.Kind != "Pod" || ref.Namespace != namespace ||
		(endpoint.Conditions.Terminating != nil && *endpoint.Conditions.Terminating) || len(endpoint.Addresses) == 0 {
		return false
	}
	pod := pods[ref.UID]
	if pod == nil || pod.Name != ref.Name {
		return false
	}
	for _, address := range endpoint.Addresses {
		if !slices.ContainsFunc(pod.Status.PodIPs, func(ip core.PodIP) bool { return ip.IP == address }) {
			return false
		}
	}
	return true
}

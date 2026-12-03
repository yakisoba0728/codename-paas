package kubernetes

import (
	"context"
	"maps"
	"slices"

	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	discovery "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"

	"github.com/codename-dev/codename/internal/ports/runtime"
)

const endpointsController = "endpointslice-controller.k8s.io"

func (e *Executor) publicServing(ctx context.Context, service *core.Service, deployment *apps.Deployment, host runtime.ApprovedHostname, expect runtime.ExpectedService) (bool, error) {
	if e.config.Probe == nil || deployment.Annotations[revisionKey] != expect.Revision.String() {
		return false, nil
	}
	ready, err := e.endpointsReady(ctx, service, deployment)
	if err != nil || !ready {
		return false, err
	}
	result, err := e.config.Probe.ProbePublic(ctx, host, expect)
	if err != nil || !result.Reachable || !result.TLSValid || result.StatusCode < 200 || result.StatusCode >= 500 {
		// In-flight Gateway reconciliation can temporarily fail the network probe.
		return false, nil
	}
	return e.endpointsReady(ctx, service, deployment)
}

func (e *Executor) endpointsReady(ctx context.Context, service *core.Service, deployment *apps.Deployment) (bool, error) {
	current, err := e.kube.CoreV1().Services(service.Namespace).Get(ctx, service.Name, meta.GetOptions{})
	if apierrors.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if current.UID == "" || current.UID != service.UID || current.ResourceVersion != service.ResourceVersion ||
		!maps.Equal(current.Spec.Selector, service.Spec.Selector) || len(service.Spec.Selector) == 0 ||
		!labels.SelectorFromSet(service.Spec.Selector).Matches(labels.Set(deployment.Spec.Template.Labels)) ||
		deployment.UID == "" || deployment.Spec.Replicas == nil || *deployment.Spec.Replicas <= 0 {
		return false, nil
	}
	pods, err := e.readyDeploymentPods(ctx, deployment)
	if err != nil || len(pods) != int(*deployment.Spec.Replicas) {
		return false, err
	}
	slicesForService, err := e.kube.DiscoveryV1().EndpointSlices(service.Namespace).List(ctx, meta.ListOptions{
		LabelSelector: labels.SelectorFromSet(labels.Set{discovery.LabelServiceName: service.Name}).String(),
	})
	if err != nil {
		return false, err
	}
	return matchingReadyEndpoints(service, slicesForService.Items, pods)
}

func (e *Executor) readyDeploymentPods(ctx context.Context, deployment *apps.Deployment) (map[types.UID]*core.Pod, error) {
	namespace := deployment.Namespace
	sets, err := e.kube.AppsV1().ReplicaSets(namespace).List(ctx, meta.ListOptions{})
	if err != nil {
		return nil, err
	}
	controllers := make(map[types.UID]string)
	for _, set := range sets.Items {
		if set.DeletionTimestamp == nil && controlledBy(&set, apps.SchemeGroupVersion.String(), "Deployment", deployment.Name, deployment.UID) {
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

func matchingReadyEndpoints(service *core.Service, slices []discovery.EndpointSlice, pods map[types.UID]*core.Pod) (bool, error) {
	observed := make(map[types.UID]bool)
	for _, slice := range slices {
		if slice.Labels[discovery.LabelManagedBy] != endpointsController ||
			!controlledBy(&slice, "v1", "Service", service.Name, service.UID) {
			return false, ErrForeignResource
		}
		for _, endpoint := range slice.Endpoints {
			if endpoint.Conditions.Ready == nil || !*endpoint.Conditions.Ready {
				continue
			}
			if !matchesEndpointPod(service.Namespace, endpoint, pods) {
				return false, nil
			}
			observed[endpoint.TargetRef.UID] = true
		}
	}
	return len(observed) == len(pods), nil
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

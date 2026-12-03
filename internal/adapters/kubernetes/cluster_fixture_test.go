package kubernetes

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	discovery "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	kuberuntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/codename-dev/codename/internal/ports/runtime"
)

var (
	serviceResource = core.SchemeGroupVersion.WithResource("services")
	podResource     = core.SchemeGroupVersion.WithResource("pods")
	podKind         = core.SchemeGroupVersion.WithKind("Pod")
)

const stableServiceUID = types.UID("stable-service")

type serviceUpdate struct {
	at      time.Time
	service *core.Service
}

// shiftCluster stands in for the controllers a SHIFT observes. Every revision
// gets a ready ReplicaSet and Pods, and EndpointSlice lists follow the live
// Service selector as the EndpointSlice controller would publish them.
type shiftCluster struct {
	t        *testing.T
	executor *Executor
	client   *fake.Clientset

	mu       sync.Mutex
	pods     int
	lists    map[string]int
	updates  []serviceUpdate
	deletes  int
	withheld map[string]bool
	// foreign reports whether the given list for the selected revision still
	// returns a slice owned by an earlier Service.
	foreign func(revision string, list int) bool
}

func newShiftCluster(t *testing.T, timeout time.Duration) *shiftCluster {
	t.Helper()
	config := fixtureConfig(runtime.ProfileIngress)
	config.RolloutTimeout = timeout
	c := &shiftCluster{t: t, client: fake.NewSimpleClientset(), lists: map[string]int{}, withheld: map[string]bool{}}
	c.executor = &Executor{config: config, kube: c.client}
	c.client.PrependReactor("list", "endpointslices", c.endpointSlices)
	c.client.PrependReactor("create", "services", func(action k8stesting.Action) (bool, kuberuntime.Object, error) {
		action.(k8stesting.CreateAction).GetObject().(*core.Service).UID = stableServiceUID
		return false, nil, nil
	})
	c.client.PrependReactor("update", "services", func(action k8stesting.Action) (bool, kuberuntime.Object, error) {
		updated := action.(k8stesting.UpdateAction).GetObject().(*core.Service)
		c.mu.Lock()
		defer c.mu.Unlock()
		c.updates = append(c.updates, serviceUpdate{at: time.Now(), service: updated.DeepCopy()})
		return false, nil, nil
	})
	// The connector Role grants no services delete.
	c.client.PrependReactor("delete", "services", func(action k8stesting.Action) (bool, kuberuntime.Object, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.deletes++
		name := action.(k8stesting.DeleteAction).GetName()
		return true, nil, apierrors.NewForbidden(serviceResource.GroupResource(), name, errors.New("services delete is not granted"))
	})
	return c
}

func (c *shiftCluster) add(objects ...kuberuntime.Object) {
	c.t.Helper()
	for _, object := range objects {
		if err := c.client.Tracker().Add(object); err != nil {
			c.t.Fatal(err)
		}
	}
}

func (c *shiftCluster) addRevision(spec runtime.KubernetesRevisionSpec) *apps.Deployment {
	c.t.Helper()
	deployment := c.executor.deployment(c.executor.metadata(spec.Ref), spec)
	uid := "deployment-" + spec.RevisionID.String()
	deployment.UID, deployment.Generation = types.UID(uid), 1
	deployment.Status = apps.DeploymentStatus{ObservedGeneration: 1, Replicas: spec.Replicas, ReadyReplicas: spec.Replicas,
		UpdatedReplicas: spec.Replicas, AvailableReplicas: spec.Replicas}
	set := &apps.ReplicaSet{ObjectMeta: meta.ObjectMeta{Name: deployment.Name + "-set", Namespace: deployment.Namespace, UID: types.UID(uid + "-set"),
		OwnerReferences: []meta.OwnerReference{fixtureOwner("apps/v1", "Deployment", deployment.Name, uid)}}}
	c.add(deployment, set)
	for range spec.Replicas {
		c.addPod(deployment)
	}
	return deployment
}

func (c *shiftCluster) addPod(deployment *apps.Deployment) {
	c.t.Helper()
	c.mu.Lock()
	c.pods++
	n := c.pods
	c.mu.Unlock()
	c.add(&core.Pod{
		ObjectMeta: meta.ObjectMeta{Name: fmt.Sprintf("%s-%d", deployment.Name, n), Namespace: deployment.Namespace,
			UID: types.UID(fmt.Sprintf("pod-%d", n)), Labels: deployment.Spec.Template.Labels,
			OwnerReferences: []meta.OwnerReference{fixtureOwner("apps/v1", "ReplicaSet", deployment.Name+"-set", string(deployment.UID)+"-set")}},
		Spec: deployment.Spec.Template.Spec,
		Status: core.PodStatus{PodIPs: []core.PodIP{{IP: fmt.Sprintf("10.1.0.%d", n)}},
			Conditions: []core.PodCondition{{Type: core.PodReady, Status: core.ConditionTrue}}},
	})
}

func (c *shiftCluster) endpointSlices(action k8stesting.Action) (bool, kuberuntime.Object, error) {
	name, _ := action.(k8stesting.ListAction).GetListRestrictions().Labels.RequiresExactMatch(discovery.LabelServiceName)
	object, err := c.client.Tracker().Get(serviceResource, action.GetNamespace(), name)
	if apierrors.IsNotFound(err) {
		return true, &discovery.EndpointSliceList{}, nil
	}
	if err != nil {
		return true, nil, err
	}
	service := object.(*core.Service)
	revision := service.Spec.Selector[revisionKey]
	c.mu.Lock()
	c.lists[revision]++
	foreign := c.foreign != nil && c.foreign(revision, c.lists[revision])
	withheld := c.withheld[revision]
	c.mu.Unlock()
	owner := string(service.UID)
	if foreign {
		owner = "replaced-service"
	}
	slice := discovery.EndpointSlice{ObjectMeta: meta.ObjectMeta{Name: name + "-slice", Namespace: service.Namespace,
		Labels:          map[string]string{discovery.LabelServiceName: name, discovery.LabelManagedBy: endpointsController},
		OwnerReferences: []meta.OwnerReference{fixtureOwner("v1", "Service", name, owner)}}}
	pods, err := c.client.Tracker().List(podResource, podKind, service.Namespace)
	if err != nil || withheld {
		return true, &discovery.EndpointSliceList{Items: []discovery.EndpointSlice{slice}}, err
	}
	for _, pod := range pods.(*core.PodList).Items {
		if !labels.SelectorFromSet(service.Spec.Selector).Matches(labels.Set(pod.Labels)) {
			continue
		}
		slice.Ports = endpointPorts(service.Spec.Ports, pod.Spec.Containers[0].Ports)
		slice.Endpoints = append(slice.Endpoints, discovery.Endpoint{
			Addresses: []string{pod.Status.PodIPs[0].IP}, Conditions: discovery.EndpointConditions{Ready: new(true)},
			TargetRef: &core.ObjectReference{Kind: "Pod", Namespace: pod.Namespace, Name: pod.Name, UID: pod.UID},
		})
	}
	return true, &discovery.EndpointSliceList{Items: []discovery.EndpointSlice{slice}}, nil
}

func endpointPorts(ports []core.ServicePort, container []core.ContainerPort) []discovery.EndpointPort {
	var result []discovery.EndpointPort
	for _, port := range ports {
		for _, target := range container {
			if target.Name == port.TargetPort.StrVal {
				result = append(result, discovery.EndpointPort{Name: new(port.Name), Port: new(target.ContainerPort)})
			}
		}
	}
	return result
}

func (c *shiftCluster) service(name string) *core.Service {
	c.t.Helper()
	live, err := c.client.CoreV1().Services(c.executor.config.Namespace).Get(c.t.Context(), name, meta.GetOptions{})
	if err != nil {
		c.t.Fatal(err)
	}
	return live
}

// updated counts the Service updates the executor made.
func (c *shiftCluster) updated() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.updates)
}

func (c *shiftCluster) exists(deployment *apps.Deployment) bool {
	c.t.Helper()
	_, err := c.client.AppsV1().Deployments(deployment.Namespace).Get(c.t.Context(), deployment.Name, meta.GetOptions{})
	if err != nil && !apierrors.IsNotFound(err) {
		c.t.Fatal(err)
	}
	return err == nil
}

func (c *shiftCluster) counts(revision runtime.ID) (lists, deletes int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lists[revision.String()], c.deletes
}

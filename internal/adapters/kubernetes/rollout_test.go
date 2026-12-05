package kubernetes

import (
	"context"
	"errors"
	"maps"
	"reflect"
	"testing"
	"time"

	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	discovery "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

func TestStablePortsAndDrainJournal(t *testing.T) {
	executor, _ := fixtureExecutor(t, runtime.ProfileGateway)
	prior := guardedRevision()
	revision := prior
	revision.RevisionID, revision.Ref.Generation, revision.Ref.Fence = work.ID{10}, 2, 2
	revision.Port = 0
	revision.Ports = []runtime.KubernetesPort{{Name: "http", Port: 8888}, {Name: "metrics", Port: 9000}}
	previous := executor.deployment(executor.metadata(prior.Ref), prior)
	candidate := executor.deployment(executor.metadata(revision.Ref), revision)
	active := service(executor.metadata(prior.Ref), previous, portsForDeployment(previous))
	active.UID = "fixture-service"
	executor.kube = fake.NewSimpleClientset(active, previous, candidate)
	action := switchAction{Ref: revision.Ref, RevisionID: revision.RevisionID, routes: []servingRoute{{portName: "http"}}}
	selected, err := executor.selectCandidate(t.Context(), active, candidate, action, revision.Replicas)
	if err != nil {
		t.Fatal(err)
	}
	if selected.Spec.Selector[revisionKey] != revision.RevisionID.String() || selected.Spec.Ports[0].Port != int32(prior.Port) ||
		selected.Spec.Ports[0].TargetPort.StrVal != "http" || selected.Spec.Ports[1].Port != 9000 {
		t.Fatalf("unexpected stable selector or ports: %+v", selected.Spec)
	}
	if err := executor.commitSwitch(t.Context(), selected); err != nil {
		t.Fatal(err)
	}
	retire := runtime.KubernetesRetirementSpec{Ref: revision.Ref, RevisionID: prior.RevisionID, DrainTimeout: time.Hour}
	if err := executor.retireRevision(t.Context(), retire); !errors.Is(err, errcode.RUN002) {
		t.Fatalf("retirement before deadline: %v", err)
	}
	retire.DrainTimeout = 0
	if err := executor.retireRevision(t.Context(), retire); err != nil {
		t.Fatal(err)
	}
	if err := executor.retireRevision(t.Context(), retire); err != nil {
		t.Fatalf("repeat retirement: %v", err)
	}
	if _, err := executor.kube.AppsV1().Deployments(executor.config.Namespace).Get(t.Context(), previous.Name, meta.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("old revision still exists: %v", err)
	}
	retire.RevisionID = revision.RevisionID
	if err := executor.retireRevision(t.Context(), retire); !errors.Is(err, errcode.RUN002) {
		t.Fatalf("active revision retirement: %v", err)
	}
}

func TestSelectCandidatePreservesLegacyAndRejectsRemovedRoutePort(t *testing.T) {
	executor, _ := fixtureExecutor(t, runtime.ProfileGateway)
	prior := guardedRevision()
	stamp := executor.metadata(prior.Ref)
	legacy := executor.deployment(stamp, prior)
	legacy.Name = stamp.Name
	legacy.Labels = maps.Clone(stamp.Labels)
	active := service(stamp, legacy, portsForDeployment(legacy))
	active.Spec.Selector = stamp.Labels
	executor.kube = fake.NewSimpleClientset(active, legacy)
	next := prior
	next.RevisionID = work.ID{10}
	next.Port = 0
	next.Ports = []runtime.KubernetesPort{{Name: "admin", Port: 9000}}
	candidate := executor.deployment(executor.metadata(next.Ref), next)
	if candidate.Spec.Selector.MatchLabels[domain+"resource"] != "" {
		t.Fatal("legacy Service selector would route to the candidate")
	}
	_, err := executor.selectCandidate(t.Context(), active, candidate, switchAction{
		Ref: next.Ref, RevisionID: next.RevisionID, routes: []servingRoute{{portName: "http"}},
	}, next.Replicas)
	if !errors.Is(err, errcode.REQ006) || !reflect.DeepEqual(active.Spec.Selector, stamp.Labels) {
		t.Fatalf("old route port removal: %v", err)
	}
}

func TestEndpointSlicesOnlyStableServiceOwnedReadyPods(t *testing.T) {
	executor, _ := fixtureExecutor(t, runtime.ProfileGateway)
	revision := guardedRevision()
	deployment := executor.deployment(executor.metadata(revision.Ref), revision)
	deployment.UID = "candidate"
	deployment.Generation = 2
	deployment.Status = apps.DeploymentStatus{ObservedGeneration: 2, Replicas: 1, ReadyReplicas: 1, UpdatedReplicas: 1, AvailableReplicas: 1}
	service := service(executor.metadata(revision.Ref), deployment, portsForDeployment(deployment))
	service.UID = "fixture-service"
	set := &apps.ReplicaSet{ObjectMeta: meta.ObjectMeta{Name: deployment.Name + "-set", Namespace: service.Namespace, UID: "fixture-set",
		OwnerReferences: []meta.OwnerReference{fixtureOwner("apps/v1", "Deployment", deployment.Name, string(deployment.UID))}}}
	pod := &core.Pod{
		ObjectMeta: meta.ObjectMeta{Name: deployment.Name + "-pod", Namespace: service.Namespace, UID: "fixture-pod",
			Labels:          deployment.Spec.Template.Labels,
			OwnerReferences: []meta.OwnerReference{fixtureOwner("apps/v1", "ReplicaSet", set.Name, string(set.UID))}},
		Spec: deployment.Spec.Template.Spec,
		Status: core.PodStatus{PodIPs: []core.PodIP{{IP: "10.1.0.1"}},
			Conditions: []core.PodCondition{{Type: core.PodReady, Status: core.ConditionTrue}}},
	}
	slice := &discovery.EndpointSlice{
		ObjectMeta: meta.ObjectMeta{Name: "fixture", Namespace: service.Namespace,
			Labels:          map[string]string{discovery.LabelServiceName: service.Name, discovery.LabelManagedBy: endpointsController},
			OwnerReferences: []meta.OwnerReference{fixtureOwner("v1", "Service", service.Name, string(service.UID))},
		},
		Ports: []discovery.EndpointPort{{Name: new("http"), Port: new(int32(revision.Port))}},
		Endpoints: []discovery.Endpoint{{
			TargetRef:  &core.ObjectReference{Kind: "Pod", Namespace: service.Namespace, Name: pod.Name, UID: pod.UID},
			Addresses:  []string{pod.Status.PodIPs[0].IP},
			Conditions: discovery.EndpointConditions{Ready: new(true)},
		}},
	}
	for _, sample := range []struct {
		name             string
		mutate           func(*core.Service, *apps.ReplicaSet, *core.Pod, *discovery.EndpointSlice)
		mutateDeployment func(*apps.Deployment)
		minimum          int32
		want             bool
		wantErr          error
	}{
		{name: "all ready", want: true},
		{name: "signed replica minimum", minimum: 2},
		{name: "owned empty slice", mutate: func(_ *core.Service, _ *apps.ReplicaSet, pod *core.Pod, slice *discovery.EndpointSlice) {
			pod.Status.Conditions = nil
			slice.Endpoints = nil
		}},
		{name: "candidate generation changed", mutateDeployment: func(current *apps.Deployment) { current.Generation++; current.Status.ObservedGeneration++ }},
		{name: "controller has not observed generation", mutateDeployment: func(current *apps.Deployment) { current.Status.ObservedGeneration-- }},
		{name: "candidate was replaced", mutateDeployment: func(current *apps.Deployment) { current.UID = "replacement" }},
		{name: "candidate scaled to zero", mutateDeployment: func(current *apps.Deployment) { current.Spec.Replicas = new(int32(0)) }},
		{name: "wrong endpoint port name", mutate: func(_ *core.Service, _ *apps.ReplicaSet, _ *core.Pod, slice *discovery.EndpointSlice) {
			slice.Ports[0].Name = new("another")
		}},
		{name: "wrong endpoint port number", mutate: func(_ *core.Service, _ *apps.ReplicaSet, _ *core.Pod, slice *discovery.EndpointSlice) {
			slice.Ports[0].Port = new(int32(9090))
		}},
		{name: "selector changed", mutate: func(service *core.Service, _ *apps.ReplicaSet, _ *core.Pod, _ *discovery.EndpointSlice) {
			service.Spec.Selector[revisionKey] = "earlier"
		}},
		{name: "stale pod UID", mutate: func(_ *core.Service, _ *apps.ReplicaSet, _ *core.Pod, slice *discovery.EndpointSlice) {
			slice.Endpoints[0].TargetRef.UID = "old-pod"
		}},
		{name: "other address", mutate: func(_ *core.Service, _ *apps.ReplicaSet, _ *core.Pod, slice *discovery.EndpointSlice) {
			slice.Endpoints[0].Addresses[0] = "10.1.0.2"
		}},
		{name: "foreign deployment", mutate: func(_ *core.Service, set *apps.ReplicaSet, _ *core.Pod, _ *discovery.EndpointSlice) {
			set.OwnerReferences[0].UID = "other"
		}},
		{name: "foreign replica set", mutate: func(_ *core.Service, _ *apps.ReplicaSet, pod *core.Pod, _ *discovery.EndpointSlice) {
			pod.OwnerReferences[0].UID = "other"
		}},
		{name: "foreign pod with matching labels", mutate: func(_ *core.Service, _ *apps.ReplicaSet, pod *core.Pod, _ *discovery.EndpointSlice) {
			pod.OwnerReferences = nil
		}},
		{name: "missing ready pod from endpoint set", mutate: func(_ *core.Service, _ *apps.ReplicaSet, _ *core.Pod, slice *discovery.EndpointSlice) {
			slice.Endpoints[0].Conditions.Ready = new(false)
		}},
		{name: "terminating endpoint", mutate: func(_ *core.Service, _ *apps.ReplicaSet, _ *core.Pod, slice *discovery.EndpointSlice) {
			slice.Endpoints[0].Conditions.Terminating = new(true)
		}},
		{name: "foreign slice owner", mutate: func(_ *core.Service, _ *apps.ReplicaSet, _ *core.Pod, slice *discovery.EndpointSlice) {
			slice.OwnerReferences = nil
		}, wantErr: ErrForeignResource},
		{name: "foreign slice manager", mutate: func(_ *core.Service, _ *apps.ReplicaSet, _ *core.Pod, slice *discovery.EndpointSlice) {
			slice.Labels[discovery.LabelManagedBy] = "test"
		}, wantErr: ErrForeignResource},
	} {
		t.Run(sample.name, func(t *testing.T) {
			current, controller, actual, endpoints := service.DeepCopy(), set.DeepCopy(), pod.DeepCopy(), slice.DeepCopy()
			if sample.mutate != nil {
				sample.mutate(current, controller, actual, endpoints)
			}
			live := deployment.DeepCopy()
			if sample.mutateDeployment != nil {
				sample.mutateDeployment(live)
			}
			executor := &Executor{config: executor.config, kube: fake.NewSimpleClientset(current, live, controller, actual, endpoints)}
			ready, err := executor.serving(t.Context(), service, deploymentTarget(deployment, max(revision.Replicas, sample.minimum)), "",
				runtime.ExpectedService{Revision: revision.RevisionID})
			if ready != sample.want || !errors.Is(err, sample.wantErr) {
				t.Fatalf("endpoint readiness = %t, %v", ready, err)
			}
		})
	}
}

func TestWorkerRevisionWaitsForReadySuccessor(t *testing.T) {
	executor := &Executor{config: fixtureConfig(runtime.ProfileGateway)}
	previous := guardedRevision()
	previous.Port = 0
	next := previous
	next.RevisionID, next.Ref.Generation, next.Ref.Fence = work.ID{10}, 2, 2
	old := executor.deployment(executor.metadata(previous.Ref), previous)
	candidate := executor.deployment(executor.metadata(next.Ref), next)
	old.Status = apps.DeploymentStatus{Replicas: 1, ReadyReplicas: 1, UpdatedReplicas: 1, AvailableReplicas: 1}
	executor.kube = fake.NewSimpleClientset(old, candidate)
	action := runtime.KubernetesRetirementSpec{Ref: next.Ref, RevisionID: previous.RevisionID}
	if err := executor.retireRevision(t.Context(), action); !errors.Is(err, errcode.RUN002) {
		t.Fatalf("unready worker allowed retirement: %v", err)
	}
	candidate.Status = old.Status
	candidate.Status.Conditions = []apps.DeploymentCondition{{Type: apps.DeploymentAvailable, Status: core.ConditionTrue, LastTransitionTime: meta.Now()}}
	deployments := executor.kube.AppsV1().Deployments(executor.config.Namespace)
	if _, err := deployments.UpdateStatus(context.Background(), candidate, meta.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := executor.retireRevision(t.Context(), action); err != nil {
		t.Fatal(err)
	}
}

func TestPendingSwitchFencesCandidatesAndAllowsReplay(t *testing.T) {
	executor, _ := fixtureExecutor(t, runtime.ProfileGateway)
	revision := guardedRevision()
	deployment := executor.deployment(executor.metadata(revision.Ref), revision)
	active := service(executor.metadata(revision.Ref), deployment, portsForDeployment(deployment))
	active.Annotations[switchKey] = "{}"
	executor.kube = fake.NewSimpleClientset(active, deployment)
	if err := executor.applyRevision(t.Context(), revision); err != nil {
		t.Fatalf("pending candidate replay: %v", err)
	}
	newer := revision
	newer.RevisionID, newer.Ref.Generation, newer.Ref.Fence = work.ID{10}, 2, 2
	if err := executor.applyRevision(t.Context(), newer); !errors.Is(err, errcode.WORK002) {
		t.Fatalf("concurrent candidate was not fenced: %v", err)
	}
	delete(active.Annotations, switchKey)
	before := maps.Clone(active.Spec.Selector)
	stamp := executor.metadata(newer.Ref)
	if err := executor.stampActiveRevision(t.Context(), active, stamp, revision.RevisionID); err != nil {
		t.Fatal(err)
	}
	if !matchesStamp(active, stamp) || !maps.Equal(active.Spec.Selector, before) {
		t.Fatal("refreshing the active revision changed its selector")
	}
}

func TestShiftRequiresExpectedActiveRevision(t *testing.T) {
	executor, server := fixtureExecutor(t, runtime.ProfileGateway)
	existing := guardedRevision()
	checkApply(t, executor, revisionAction(t, existing))
	posts, patches := server.counts()
	next := existing
	next.Ref.Generation++
	next.Ref.Fence++
	next.RevisionID, next.Stage = work.ID{10}, runtime.KubernetesShift
	for _, prior := range []work.ID{{}, {99}} {
		next.ExpectedActiveRevisionID = prior
		receipt, err := executor.Apply(t.Context(), bound(t, executor, revisionAction(t, next)))
		if !errors.Is(err, errcode.AGENT003) || receipt.Outcome != runtime.OutcomeRejected {
			t.Fatalf("unexpected current revision allowed SHIFT: %+v %v", receipt, err)
		}
	}
	if gotPosts, gotPatches := server.counts(); gotPosts != posts || gotPatches != patches {
		t.Fatal("a rejected SHIFT changed the live Service")
	}
}

func TestPrepareDoesNotBindInitialService(t *testing.T) {
	executor, _ := fixtureExecutor(t, runtime.ProfileGateway)
	spec := guardedRevision()
	spec.Stage = runtime.KubernetesPrepare
	checkApply(t, executor, revisionAction(t, spec))
	stamp := executor.metadata(spec.Ref)
	candidate, err := executor.revisionDeployment(t.Context(), stamp, spec.RevisionID)
	if err != nil || candidate == nil {
		t.Fatalf("PREPARE did not stage the candidate: %v", err)
	}
	_, err = executor.kube.CoreV1().Services(executor.config.Namespace).Get(t.Context(), stamp.Name, meta.GetOptions{})
	if !apierrors.IsNotFound(err) {
		t.Fatalf("PREPARE bound a Service before SHIFT: %v", err)
	}
}

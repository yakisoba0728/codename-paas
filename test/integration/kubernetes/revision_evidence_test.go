//go:build integration

package kubernetes_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	apps "k8s.io/api/apps/v1"
	authorization "k8s.io/api/authorization/v1"
	core "k8s.io/api/core/v1"
	discovery "k8s.io/api/discovery/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	client "k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/util/retry"

	adapter "github.com/codename-dev/codename/internal/adapters/kubernetes"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	planner "github.com/codename-dev/codename/internal/runtimeplan/kubernetes"
)

const testPlacementLabel = "codename.example/test-placement"

func testNodeRequirementRejections(t *testing.T, executor *adapter.Executor, admin client.Interface, config adapter.Config, placement runtime.ResolvedPlacement) {
	t.Helper()
	placement.Resource.ID = work.ID{11}
	observation, err := executor.Observe(t.Context(), config.Target, placement.Resource)
	check(t, err)
	settings := *placement.Kubernetes
	placement.Kubernetes = &settings
	for _, sample := range []struct {
		name, operator, label string
		want                  error
	}{
		{name: "unsupported operator", operator: "In", label: "workload", want: runtime.ErrUnsupported},
		{name: "no matching node", operator: runtime.KubernetesNodeEquals, label: "missing", want: runtime.ErrInvalidPlacement},
	} {
		t.Run(sample.name, func(t *testing.T) {
			settings.NodeRequirements = []runtime.KubernetesNodeRequirement{{Key: testPlacementLabel, Operator: sample.operator, Value: sample.label}}
			plan, err := (planner.Planner{}).Plan(placement, observation)
			if !errors.Is(err, sample.want) || len(plan.Actions) != 0 {
				t.Fatalf("node selector plan = %+v: %v", plan, err)
			}
			assertMissingDeployment(t, admin, config.Namespace, placement.Resource)
		})
	}
}

func testSelectedNode(t *testing.T, admin client.Interface, namespace string, placement runtime.ResolvedPlacement, matching, other string) {
	t.Helper()
	for name, label := range map[string]string{matching: "workload", other: "other"} {
		node, err := admin.CoreV1().Nodes().Get(t.Context(), name, meta.GetOptions{})
		check(t, err)
		if node.Labels[testPlacementLabel] != label || node.Spec.Unschedulable ||
			!slices.ContainsFunc(node.Status.Conditions, func(condition core.NodeCondition) bool {
				return condition.Type == core.NodeReady && condition.Status == core.ConditionTrue
			}) {
			t.Fatalf("unexpected scheduling fixture node %q: labels=%v", name, node.Labels)
		}
	}
	pods, err := admin.CoreV1().Pods(namespace).List(t.Context(), meta.ListOptions{LabelSelector: revisionLabel + "=" + placement.RevisionID.String()})
	check(t, err)
	if len(pods.Items) != 1 || pods.Items[0].Spec.NodeName != matching ||
		pods.Items[0].Spec.NodeSelector[testPlacementLabel] != "workload" {
		t.Fatalf("required-label Pods scheduled outside %s: %+v", matching, pods.Items)
	}
	t.Logf("필수 라벨 일치 노드 %s에만 배치, 다른 라벨 노드 %s 제외", matching, other)
}

func testEndpointOwnershipFailures(t *testing.T, limited *rest.Config, admin, connector client.Interface, config adapter.Config, current runtime.ResolvedPlacement) {
	t.Helper()
	config.RolloutTimeout = 7 * time.Second
	executor, err := adapter.New(limited, config)
	check(t, err)
	t.Run("SameLabelForeignPod", func(t *testing.T) {
		candidate := nextPlacement(current, work.ID{16})
		candidate.Resource.Generation++
		candidate.Resource.Fence++
		plan := stage(t, executor, config, candidate)
		waitForCandidatePods(t, admin, config.Namespace, candidate.RevisionID)
		foreign := createExternalReplicaSet(t, admin, config.Namespace, candidate)
		seen := watchEndpoint(t, admin, config.Namespace, objectName(candidate.Resource), foreign.UID)
		shift := plan.Actions[1].(runtime.KubernetesRevision).Spec()
		receipt, err := executor.Apply(t.Context(), signedRevision(t, config, shift))
		if !errors.Is(err, errcode.RUN002) || receipt.Outcome != runtime.OutcomeRejected {
			t.Fatalf("foreign ready Pod allowed or prevented safe rollback: %+v %v", receipt, err)
		}
		select {
		case <-seen:
		default:
			t.Fatal("the real EndpointSlice controller did not publish the same-label foreign Pod")
		}
		assertRestoredSelection(t, connector, config.Namespace, current)
		waitForRollout(t, executor, current)
	})
	t.Run("NonControllerEndpointSlice", func(t *testing.T) {
		candidate := nextPlacement(current, work.ID{17})
		candidate.Resource.Generation += 2
		candidate.Resource.Fence += 2
		plan := stage(t, executor, config, candidate)
		waitForCandidatePods(t, admin, config.Namespace, candidate.RevisionID)
		service := readService(t, connector, config.Namespace, current.Resource)
		collection := admin.DiscoveryV1().EndpointSlices(config.Namespace)
		foreign, err := collection.Create(t.Context(), &discovery.EndpointSlice{
			ObjectMeta: meta.ObjectMeta{Name: config.Namespace + "-foreign",
				Labels:          map[string]string{discovery.LabelServiceName: service.Name, discovery.LabelManagedBy: "codename-fixture"},
				OwnerReferences: []meta.OwnerReference{*meta.NewControllerRef(service, core.SchemeGroupVersion.WithKind("Service"))}},
			AddressType: discovery.AddressTypeIPv4,
		}, meta.CreateOptions{})
		check(t, err)
		selectedAt := observeSelectorSwitch(t, admin, config.Namespace, service, candidate.RevisionID)
		shift := signedRevision(t, config, plan.Actions[1].(runtime.KubernetesRevision).Spec())
		receipt, err := executor.Apply(t.Context(), shift)
		check(t, collection.Delete(t.Context(), foreign.Name, meta.DeleteOptions{Preconditions: &meta.Preconditions{UID: &foreign.UID}}))
		if !errors.Is(err, errcode.WORK002) || receipt.Outcome != runtime.OutcomeUnknown {
			t.Fatalf("non-controller EndpointSlice allowed a confirmed switch or rollback: %+v %v", receipt, err)
		}
		waitSelectorSwitch(t, selectedAt)
		assertRestoredSelection(t, connector, config.Namespace, current)
		confirmRestoredShift(t, executor, shift, admin, current, config.Namespace)
		waitForRollout(t, executor, current)
	})
}

func assertRestoredSelection(t *testing.T, connector client.Interface, namespace string, current runtime.ResolvedPlacement) {
	t.Helper()
	service := readService(t, connector, namespace, current.Resource)
	if service.Spec.Selector[revisionLabel] != current.RevisionID.String() {
		t.Fatalf("selector was not restored: %+v", service.Spec.Selector)
	}
}

func createExternalReplicaSet(t *testing.T, admin client.Interface, namespace string, candidate runtime.ResolvedPlacement) *core.Pod {
	t.Helper()
	deployments, err := admin.AppsV1().Deployments(namespace).List(t.Context(), meta.ListOptions{LabelSelector: revisionLabel + "=" + candidate.RevisionID.String()})
	check(t, err)
	if len(deployments.Items) != 1 {
		t.Fatalf("expected one candidate Deployment: %d", len(deployments.Items))
	}
	template := deployments.Items[0].Spec.Template.DeepCopy()
	template.Labels["fixture.example/owner"] = "foreign"
	_, err = admin.AppsV1().ReplicaSets(namespace).Create(t.Context(), &apps.ReplicaSet{
		ObjectMeta: meta.ObjectMeta{Name: namespace + "-external"},
		Spec: apps.ReplicaSetSpec{
			Replicas: new(int32(1)), Selector: &meta.LabelSelector{MatchLabels: map[string]string{"fixture.example/owner": "foreign"}},
			Template: *template,
		},
	}, meta.CreateOptions{})
	check(t, err)

	var ready *core.Pod
	check(t, wait.PollUntilContextTimeout(t.Context(), 100*time.Millisecond, 15*time.Second, true, func(ctx context.Context) (bool, error) {
		pods, err := admin.CoreV1().Pods(namespace).List(ctx, meta.ListOptions{LabelSelector: "fixture.example/owner=foreign"})
		if err != nil || len(pods.Items) != 1 {
			return false, err
		}
		pod := &pods.Items[0]
		if slices.ContainsFunc(pod.Status.Conditions, func(c core.PodCondition) bool { return c.Type == core.PodReady && c.Status == core.ConditionTrue }) {
			ready = pod
		}
		return ready != nil, nil
	}))
	return ready
}

func watchEndpoint(t *testing.T, admin client.Interface, namespace, service string, uid types.UID) <-chan struct{} {
	t.Helper()
	collection := admin.DiscoveryV1().EndpointSlices(namespace)
	selector := discovery.LabelServiceName + "=" + service
	current, err := collection.List(t.Context(), meta.ListOptions{LabelSelector: selector})
	check(t, err)
	stream, err := collection.Watch(t.Context(), meta.ListOptions{LabelSelector: selector, ResourceVersion: current.ResourceVersion})
	check(t, err)
	t.Cleanup(stream.Stop)
	seen := make(chan struct{})
	go func() {
		for event := range stream.ResultChan() {
			slice, ok := event.Object.(*discovery.EndpointSlice)
			if ok && slices.ContainsFunc(slice.Endpoints, func(endpoint discovery.Endpoint) bool {
				return endpoint.Conditions.Ready != nil && *endpoint.Conditions.Ready && endpoint.TargetRef != nil && endpoint.TargetRef.UID == uid
			}) {
				close(seen)
				return
			}
		}
	}()
	return seen
}

func enforceEvidenceRBAC(t *testing.T, connector client.Interface, namespace string) {
	t.Helper()
	for _, resource := range []struct{ group, name string }{{"", "pods"}, {"apps", "replicasets"}, {"discovery.k8s.io", "endpointslices"}} {
		for _, verb := range []string{"get", "list", "watch", "create", "update", "patch", "delete", "deletecollection"} {
			review, err := connector.AuthorizationV1().SelfSubjectAccessReviews().Create(t.Context(), &authorization.SelfSubjectAccessReview{
				Spec: authorization.SelfSubjectAccessReviewSpec{ResourceAttributes: &authorization.ResourceAttributes{
					Group: resource.group, Resource: resource.name, Namespace: namespace, Verb: verb,
				}},
			}, meta.CreateOptions{})
			check(t, err)
			want := verb == "get" || verb == "list" || verb == "watch"
			if review.Status.Allowed != want || review.Status.EvaluationError != "" {
				t.Fatalf("connector %s %s allowed=%t, want=%t: %s", verb, resource.name, review.Status.Allowed, want, review.Status.EvaluationError)
			}
		}
	}
}

// testEndpointReconciliation uses only resources owned by this disposable profile.
func testEndpointReconciliation(t *testing.T, executor *adapter.Executor, admin client.Interface, config adapter.Config, placement runtime.ResolvedPlacement) {
	t.Helper()
	t.Run("EndpointReconciliation", func(t *testing.T) {
		ns := config.Namespace
		setSelector := revisionLabel + "=" + placement.RevisionID.String()
		deployments := admin.AppsV1().Deployments(ns)
		current, err := deployments.List(t.Context(), meta.ListOptions{LabelSelector: setSelector})
		check(t, err)
		if len(current.Items) != 1 {
			t.Fatalf("expected the selected Deployment: %d", len(current.Items))
		}
		deployment := current.Items[0]
		podSelector := meta.FormatLabelSelector(deployment.Spec.Selector)
		sets := admin.AppsV1().ReplicaSets(ns)
		pods := admin.CoreV1().Pods(ns)
		before, err := pods.List(t.Context(), meta.ListOptions{LabelSelector: podSelector})
		check(t, err)
		if len(before.Items) != 1 {
			t.Fatalf("expected one ready workload Pod: %d", len(before.Items))
		}
		old := before.Items[0]
		check(t, deleteFixtureByUID(t.Context(), old.UID, func(ctx context.Context) error {
			return pods.Delete(ctx, old.Name, meta.DeleteOptions{GracePeriodSeconds: new(int64(0)), Preconditions: &meta.Preconditions{UID: &old.UID}})
		}, func(ctx context.Context) (types.UID, error) {
			pod, err := pods.Get(ctx, old.Name, meta.GetOptions{})
			if err != nil {
				return "", err
			}
			return pod.UID, nil
		}))
		waitForEndpointIdentity(t, executor, admin, placement, ns, 1, old.UID)
		controller := meta.GetControllerOfNoCopy(&old)
		if controller == nil || controller.Kind != "ReplicaSet" {
			t.Fatal("expected a ReplicaSet-owned Pod")
		}
		check(t, deleteFixtureByUID(t.Context(), controller.UID, func(ctx context.Context) error {
			return sets.Delete(ctx, controller.Name, meta.DeleteOptions{
				PropagationPolicy: new(meta.DeletePropagationForeground), Preconditions: &meta.Preconditions{UID: &controller.UID},
			})
		}, func(ctx context.Context) (types.UID, error) {
			set, err := sets.Get(ctx, controller.Name, meta.GetOptions{})
			if err != nil {
				return "", err
			}
			return set.UID, nil
		}))
		waitForReplicaSetReplacement(t, admin, ns, deployment.UID, controller.UID)
		waitForEndpointIdentity(t, executor, admin, placement, ns, 1, old.UID)
		if os.Getenv("R3B_MATCH_NODE") != "" {
			scaleFixture(t, admin, ns, deployment.Name, 2)
			waitForEndpointIdentity(t, executor, admin, placement, ns, 2, old.UID)
			scaleFixture(t, admin, ns, deployment.Name, 1)
			waitForEndpointIdentity(t, executor, admin, placement, ns, 1, old.UID)
		}
	})
}

func waitForEndpointIdentity(t *testing.T, executor *adapter.Executor, admin client.Interface, placement runtime.ResolvedPlacement, namespace string, count int, excluded types.UID) {
	t.Helper()
	check(t, wait.PollUntilContextTimeout(t.Context(), 200*time.Millisecond, 45*time.Second, true, func(ctx context.Context) (bool, error) {
		service := objectName(placement.Resource)
		slices, err := admin.DiscoveryV1().EndpointSlices(namespace).List(ctx, meta.ListOptions{LabelSelector: discovery.LabelServiceName + "=" + service})
		if err != nil {
			return false, err
		}
		ready := make(map[types.UID]bool)
		parts := 0
		for _, part := range slices.Items {
			inUse := false
			for _, endpoint := range part.Endpoints {
				if endpoint.Conditions.Ready != nil && *endpoint.Conditions.Ready && endpoint.TargetRef != nil {
					inUse = true
					ready[endpoint.TargetRef.UID] = true
				}
			}
			if inUse {
				parts++
			}
		}
		if len(ready) != count || ready[excluded] || parts != count {
			return false, nil
		}
		observation, err := executor.Observe(ctx, placement.Target, placement.Resource)
		return err == nil && serving(placement, observation) && observation.RevisionID == placement.RevisionID, nil
	}))
	t.Logf("준비된 Pod %d개와 EndpointSlice %d개 수렴 확인", count, count)
}

func waitForReplicaSetReplacement(t *testing.T, admin client.Interface, namespace string, deployment, old types.UID) {
	t.Helper()
	check(t, wait.PollUntilContextTimeout(t.Context(), 200*time.Millisecond, 30*time.Second, true, func(ctx context.Context) (bool, error) {
		items, err := admin.AppsV1().ReplicaSets(namespace).List(ctx, meta.ListOptions{})
		if err != nil {
			return false, err
		}
		return slices.ContainsFunc(items.Items, func(set apps.ReplicaSet) bool {
			owner := meta.GetControllerOfNoCopy(&set)
			return owner != nil && owner.UID == deployment && set.UID != old
		}), nil
	}))
}

func scaleFixture(t *testing.T, admin client.Interface, namespace, name string, replicas int32) {
	t.Helper()
	deployments := admin.AppsV1().Deployments(namespace)
	check(t, retry.RetryOnConflict(retry.DefaultRetry, func() error {
		scale, err := deployments.GetScale(t.Context(), name, meta.GetOptions{})
		if err != nil {
			return err
		}
		scale.Spec.Replicas = replicas
		_, err = deployments.UpdateScale(t.Context(), name, scale, meta.UpdateOptions{})
		return err
	}))
}

type delayedEndpoints struct {
	next    http.RoundTripper
	blocked *atomic.Bool
}

func (d delayedEndpoints) RoundTrip(request *http.Request) (*http.Response, error) {
	if d.blocked.Load() && request.Method == http.MethodGet && strings.HasSuffix(request.URL.Path, "/endpointslices") {
		const body = `{"apiVersion":"discovery.k8s.io/v1","kind":"EndpointSliceList","items":[]}`
		return &http.Response{
			StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"application/json"}},
			Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body)), Request: request,
		}, nil
	}
	return d.next.RoundTrip(request)
}

func testDelayedEndpointObservation(t *testing.T, credentials *rest.Config, config adapter.Config, placement runtime.ResolvedPlacement) {
	t.Helper()
	_, routed := routedPlacements.Load(placement.Resource.ID)
	t.Run("DelayedEndpointObservation", func(t *testing.T) {
		var blocked atomic.Bool
		blocked.Store(true)
		limited := rest.CopyConfig(credentials)
		limited.Wrap(func(next http.RoundTripper) http.RoundTripper {
			return delayedEndpoints{next: next, blocked: &blocked}
		})
		executor, err := adapter.New(limited, config)
		check(t, err)
		current, err := executor.Observe(t.Context(), config.Target, placement.Resource)
		check(t, err)
		if current.Ready {
			t.Fatal("missing EndpointSlice evidence was confirmed")
		}
		blocked.Store(false)
		observed := waitForRollout(t, executor, placement)
		if !routed && observed.Ready {
			// Only a routed placement reports public serving (D-029 supplement).
			t.Fatal("a placement without a route reported public serving")
		}
	})
}

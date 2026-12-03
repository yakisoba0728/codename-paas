//go:build integration

package kubernetes_test

import (
	"context"
	"reflect"
	"slices"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	client "k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	adapter "github.com/codename-dev/codename/internal/adapters/kubernetes"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

func testRestart(t *testing.T, admin client.Interface, restricted *rest.Config, config adapter.Config, placement runtime.ResolvedPlacement) work.ResourceRef {
	t.Helper()
	// The short fixture timeout accelerates route rollback. Restart waits for
	// graceful termination as well, so exercise it with the runtime default.
	config.RolloutTimeout = 0
	executor, err := adapter.New(restricted, config)
	check(t, err)
	ctx := t.Context()
	name := objectName(placement.Resource)
	deployments := admin.AppsV1().Deployments(config.Namespace)
	services := admin.CoreV1().Services(config.Namespace)
	pods := admin.CoreV1().Pods(config.Namespace)
	items, err := deployments.List(ctx, meta.ListOptions{LabelSelector: revisionLabel + "=" + placement.RevisionID.String()})
	check(t, err)
	if len(items.Items) != 1 {
		t.Fatalf("활성 리비전 Deployment 개수 불일치: %d", len(items.Items))
	}
	oldDeployment := &items.Items[0]
	deploymentName := oldDeployment.Name
	oldService, err := services.Get(ctx, name, meta.GetOptions{})
	check(t, err)
	oldRoute := captureRoute(t, restricted, admin, config, placement.Resource)
	selector := meta.FormatLabelSelector(oldDeployment.Spec.Selector)
	oldPods, err := pods.List(ctx, meta.ListOptions{LabelSelector: selector})
	check(t, err)
	if len(oldPods.Items) == 0 {
		t.Fatal("기존 Pod가 없음")
	}
	for _, pod := range oldPods.Items {
		_, err := pods.Patch(ctx, pod.Name, types.MergePatchType,
			[]byte(`{"metadata":{"finalizers":["fixture.example/restart"]}}`), meta.PatchOptions{})
		check(t, err)
	}
	releasePods := func(ctx context.Context) {
		t.Helper()
		for _, pod := range oldPods.Items {
			_, err := pods.Patch(ctx, pod.Name, types.MergePatchType,
				[]byte(`{"metadata":{"finalizers":[]}}`), meta.PatchOptions{})
			if !apierrors.IsNotFound(err) {
				check(t, err)
			}
		}
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		releasePods(cleanup)
	}()
	ref := placement.Resource
	ref.Generation = placement.Resource.Generation + 1
	ref.Fence = work.ResourceFence(ref.Generation)
	spec := runtime.KubernetesRevisionSpec{
		Stage: runtime.KubernetesRestart,
		Ref:   ref, RevisionID: placement.RevisionID, ExpectedActiveRevisionID: placement.RevisionID,
		RestartOrdinal: 1, Repository: placement.Kubernetes.Repository, Digest: placement.ImageDigest,
		Port: placement.Kubernetes.Port, Replicas: *oldDeployment.Spec.Replicas, Readiness: placement.Kubernetes.Readiness,
		Ports: placement.Kubernetes.Ports, Environment: placement.Kubernetes.Environment,
	}
	for _, label := range placement.Kubernetes.NodeRequirements {
		spec.RequiredNodeLabels = append(spec.RequiredNodeLabels, runtime.KubernetesNodeLabel{Key: label.Key, Value: label.Value})
	}
	bound := signedRevision(t, config, spec)
	type result struct {
		receipt runtime.Receipt
		err     error
	}
	done := make(chan result, 1)
	go func() {
		receipt, err := executor.Apply(ctx, bound)
		done <- result{receipt, err}
	}()
	check(t, wait.PollUntilContextTimeout(ctx, 250*time.Millisecond, 45*time.Second, true, func(ctx context.Context) (bool, error) {
		select {
		case got := <-done:
			t.Fatalf("이전 Pod가 남아 있는 동안 재시작 반환: %+v, %v", got.receipt, got.err)
		default:
		}
		replacements, err := pods.List(ctx, meta.ListOptions{LabelSelector: selector + ",codename.example/instance=1"})
		if err != nil || len(replacements.Items) != int(spec.Replicas) {
			return false, err
		}
		return !slices.ContainsFunc(replacements.Items, func(pod core.Pod) bool {
			return pod.DeletionTimestamp != nil || !slices.ContainsFunc(pod.Status.Conditions, func(condition core.PodCondition) bool {
				return condition.Type == core.PodReady && condition.Status == core.ConditionTrue
			})
		}), nil
	}))
	for _, pod := range oldPods.Items {
		current, err := pods.Get(ctx, pod.Name, meta.GetOptions{})
		check(t, err)
		if current.UID != pod.UID {
			t.Fatal("이전 UID와 종료 대기 Pod UID가 다름")
		}
	}
	releasePods(ctx)
	select {
	case got := <-done:
		check(t, got.err)
		if got.receipt.Outcome != runtime.OutcomeObserved || got.receipt.ObservedAt.IsZero() {
			t.Fatalf("롤아웃 영수증 불일치: %+v", got.receipt)
		}
	case <-time.After(45 * time.Second):
		t.Fatal("롤아웃 영수증 대기 시간 초과")
	}
	currentPods, err := pods.List(ctx, meta.ListOptions{LabelSelector: selector})
	check(t, err)
	if len(currentPods.Items) != int(spec.Replicas) {
		t.Fatalf("완료 후 Pod 수 불일치: %d", len(currentPods.Items))
	}
	for _, pod := range currentPods.Items {
		if pod.Labels["codename.example/instance"] != "1" {
			t.Fatalf("이전 템플릿 Pod가 남음: %s", pod.Name)
		}
	}
	current, err := deployments.Get(ctx, deploymentName, meta.GetOptions{})
	check(t, err)
	stableService, err := services.Get(ctx, name, meta.GetOptions{})
	check(t, err)
	stableRoute := captureRoute(t, restricted, admin, config, placement.Resource)
	if oldDeployment.UID != current.UID || oldService.UID != stableService.UID ||
		!reflect.DeepEqual(oldService.Spec, stableService.Spec) || !reflect.DeepEqual(oldRoute, stableRoute) {
		t.Fatal("Deployment 신원 또는 안정 Service·HTTPRoute 스펙이 바뀜")
	}

	placement.Resource = ref
	waitForRollout(t, executor, placement)

	spec.Stage = runtime.KubernetesPrepare
	spec.ExpectedActiveRevisionID = work.ID{}
	spec.Ref.Generation++
	spec.Ref.Fence++
	_, err = executor.Apply(ctx, signedRevision(t, config, spec))
	check(t, err)
	converged, err := deployments.Get(ctx, deploymentName, meta.GetOptions{})
	check(t, err)
	if !reflect.DeepEqual(current.Spec.Template, converged.Spec.Template) {
		t.Fatal("같은 순번의 수렴이 Pod 템플릿을 변경함")
	}
	return spec.Ref
}

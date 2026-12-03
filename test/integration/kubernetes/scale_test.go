//go:build integration

package kubernetes_test

import (
	"context"
	"maps"
	"strconv"
	"testing"
	"time"

	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"

	adapter "github.com/codename-dev/codename/internal/adapters/kubernetes"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	planner "github.com/codename-dev/codename/internal/runtimeplan/kubernetes"
)

// TestScaleServingRevisionOnK3s scales a bound revision in place. PREPARE only
// stages Deployments, so the first SHIFT binds the stable Service; each scale
// is PREPARE plus a SHIFT that keeps the same revision selected.
func TestScaleServingRevisionOnK3s(t *testing.T) {
	fixture := openConnector(t)
	shareCluster(t)
	namespace, connector := fixture.namespace, fixture.connector
	config := runtimeConfig(t, fixture.admin, namespace)
	executor, err := adapter.New(fixture.restricted, config)
	check(t, err)
	app := fixturePlacement(config.Target)
	app.Resource.ID, app.ApplicationID, app.RevisionID = work.ID{91}, work.ID{91}, work.ID{92}
	app.Kubernetes.Hostname = ""
	shiftPlan(t, executor, config, app, runtime.ID{})
	stable := readService(t, connector, namespace, app.Resource)
	if stable.Spec.Selector[revisionLabel] != app.RevisionID.String() {
		t.Fatalf("first SHIFT did not bind the revision: %v", stable.Spec.Selector)
	}
	deployments := connector.AppsV1().Deployments(namespace)
	for _, replicas := range []int32{2, 1} {
		app = nextPlacement(app, app.RevisionID)
		app.Kubernetes.Replicas = replicas
		scaleInPlace(t, executor, config, app)
		check(t, wait.PollUntilContextTimeout(t.Context(), 200*time.Millisecond, 25*time.Second, true, func(ctx context.Context) (bool, error) {
			items, err := deployments.List(ctx, meta.ListOptions{LabelSelector: "codename.example/resource=" + app.Resource.ID.String() + "," + revisionLabel + "=" + app.RevisionID.String()})
			if err != nil || len(items.Items) != 1 {
				return false, err
			}
			row := items.Items[0]
			return row.Spec.Replicas != nil && *row.Spec.Replicas == replicas &&
				row.Status.ObservedGeneration >= row.Generation && row.Status.ReadyReplicas == replicas, nil
		}))
		current := readService(t, connector, namespace, app.Resource)
		if current.UID != stable.UID || !maps.Equal(current.Spec.Selector, stable.Spec.Selector) ||
			current.Annotations["codename.example/generation"] != strconv.FormatUint(uint64(app.Resource.Generation), 10) ||
			current.Annotations["codename.example/fence"] != strconv.FormatUint(uint64(app.Resource.Fence), 10) {
			t.Fatalf("같은 리비전의 스케일이 서비스를 바꾸거나 세대를 갱신하지 않았습니다: %v %v", current.Spec.Selector, current.Annotations)
		}
	}
}

// scaleInPlace applies the planned PREPARE and same-revision SHIFT for a new
// replica count. The signed connector input encodes a single replica
// (agentwire answers E-REQ-006 otherwise), so the adapter receives the typed
// actions directly.
func scaleInPlace(t *testing.T, executor *adapter.Executor, config adapter.Config, placement runtime.ResolvedPlacement) {
	t.Helper()
	observation, err := executor.Observe(t.Context(), config.Target, placement.Resource)
	check(t, err)
	plan, err := (planner.Planner{}).Plan(placement, observation)
	check(t, err)
	if len(plan.Actions) != 2 {
		t.Fatalf("expected PREPARE and SHIFT, got %d actions", len(plan.Actions))
	}
	shift := plan.Actions[1].(runtime.KubernetesRevision).Spec()
	if shift.Stage != runtime.KubernetesShift || shift.ExpectedActiveRevisionID != placement.RevisionID {
		t.Fatalf("unexpected SHIFT: stage=%d expected=%s", shift.Stage, shift.ExpectedActiveRevisionID)
	}
	for _, action := range plan.Actions {
		applyAction(t, executor, config, action)
	}
}

// shiftPlan applies the planned PREPARE and SHIFT as signed work.
func shiftPlan(t *testing.T, executor *adapter.Executor, config adapter.Config, placement runtime.ResolvedPlacement, expected runtime.ID) {
	t.Helper()
	plan := stage(t, executor, config, placement)
	if len(plan.Actions) != 2 {
		t.Fatalf("expected PREPARE and SHIFT, got %d actions", len(plan.Actions))
	}
	shift := plan.Actions[1].(runtime.KubernetesRevision).Spec()
	if shift.Stage != runtime.KubernetesShift || shift.ExpectedActiveRevisionID != expected {
		t.Fatalf("unexpected SHIFT: stage=%d expected=%s", shift.Stage, shift.ExpectedActiveRevisionID)
	}
	receipt, err := executor.Apply(t.Context(), signedRevision(t, config, shift))
	if err != nil || receipt.Outcome != runtime.OutcomeObserved {
		t.Fatalf("signed SHIFT: %+v %v", receipt, err)
	}
}

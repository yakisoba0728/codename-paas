package kubernetes

import (
	"context"
	"maps"
	"slices"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

// OwnedResources discovers stable Services using the existing Deployment list
// and named Service get permissions in the approved namespace.
func (e *Executor) OwnedResources(ctx context.Context, target runtime.TargetRef) ([]runtime.ResourceRef, error) {
	if target != e.config.Target {
		return nil, ErrForeignResource
	}
	stamp := e.metadata(runtime.ResourceRef{})
	delete(stamp.Labels, domain+"resource")
	deployments, err := e.kube.AppsV1().Deployments(e.config.Namespace).List(ctx, meta.ListOptions{
		LabelSelector: labels.SelectorFromSet(stamp.Labels).String(), Limit: 256,
	})
	if err != nil {
		return nil, err
	}
	if deployments.Continue != "" || len(deployments.Items) > 256 {
		return nil, ErrBackend
	}
	ids := make(map[string]work.ID)
	for i := range deployments.Items {
		item := &deployments.Items[i]
		owned, err := ownedStamp(item, &stamp)
		if err == nil && item.UID != "" && item.DeletionTimestamp == nil {
			ids[owned.ID.String()] = owned.ID
		}
	}
	var resources []runtime.ResourceRef
	for _, key := range slices.Sorted(maps.Keys(ids)) {
		want := e.metadata(runtime.ResourceRef{ID: ids[key]})
		service, err := e.kube.CoreV1().Services(e.config.Namespace).Get(ctx, want.Name, meta.GetOptions{})
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		ref, err := ownedStamp(service, &want)
		if err == nil && service.UID != "" && service.DeletionTimestamp == nil &&
			service.Annotations[initialBindingKey] == "" && service.Annotations[switchKey] == "" &&
			validSelector(ref.ID, service.Spec.Selector, want.Labels) {
			resources = append(resources, ref)
		}
	}
	return resources, nil
}

func validSelector(resource runtime.ID, selector, labels map[string]string) bool {
	revision := selector[revisionKey]
	id, err := work.ParseID(revision)
	return err == nil && id != (work.ID{}) && id.String() == revision && maps.Equal(selector, revisionPodLabels(resource, id, labels))
}

// ObserveOwnedResource verifies the same stable Service before and after probing.
func (e *Executor) ObserveOwnedResource(ctx context.Context, target runtime.TargetRef, ref runtime.ResourceRef) (runtime.Observation, error) {
	if target != e.config.Target {
		return runtime.Observation{}, ErrForeignResource
	}
	stamp := e.metadata(ref)
	services := e.kube.CoreV1().Services(stamp.Namespace)
	before, err := services.Get(ctx, stamp.Name, meta.GetOptions{})
	if err != nil {
		return runtime.Observation{}, err
	}
	actual, err := ownedStamp(before, &stamp)
	if err != nil || actual != ref || before.UID == "" || before.DeletionTimestamp != nil ||
		before.Annotations[initialBindingKey] != "" || before.Annotations[switchKey] != "" ||
		!validSelector(ref.ID, before.Spec.Selector, stamp.Labels) {
		return runtime.Observation{}, ErrForeignResource
	}
	seen, err := e.Observe(ctx, target, ref)
	if err != nil || seen.Kubernetes == nil || len(seen.Kubernetes.Capabilities.Diagnostics) != 0 ||
		before.Spec.Selector[revisionKey] != seen.RevisionID.String() {
		return runtime.Observation{}, ErrBackend
	}
	if !slices.Contains(seen.Conditions, work.ResourceServing) {
		deployment, err := e.revisionDeployment(ctx, stamp, seen.RevisionID)
		if err != nil || deployment == nil || !deploymentReady(deployment) {
			return runtime.Observation{}, ErrBackend
		}
		ready, err := e.serving(ctx, before, deploymentTarget(deployment, *deployment.Spec.Replicas), "",
			runtime.ExpectedService{Resource: ref, Revision: seen.RevisionID})
		if err != nil || !ready {
			return runtime.Observation{}, ErrBackend
		}
		seen.Ready = true
		seen.Conditions = append(seen.Conditions, work.ResourceServing)
	}
	after, err := services.Get(ctx, stamp.Name, meta.GetOptions{})
	if err != nil || before.UID != after.UID || before.ResourceVersion != after.ResourceVersion {
		return runtime.Observation{}, ErrStaleResource
	}
	seen.Resource = ref
	return seen, nil
}

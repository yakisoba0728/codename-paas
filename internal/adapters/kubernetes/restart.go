package kubernetes

import (
	"context"
	"maps"
	"slices"
	"strconv"

	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/wait"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

func rollingStrategy() apps.DeploymentStrategy {
	return apps.DeploymentStrategy{
		Type: apps.RollingUpdateDeploymentStrategyType,
		RollingUpdate: &apps.RollingUpdateDeployment{
			MaxUnavailable: new(intstr.FromInt32(0)),
			MaxSurge:       new(intstr.FromInt32(1)),
		},
	}
}

func (e *Executor) restartRevision(ctx context.Context, action runtime.KubernetesRevisionSpec) error {
	stamp := e.metadata(action.Ref)
	backend, current, err := e.activeRevision(ctx, stamp)
	if err != nil {
		return err
	}
	desired := e.deployment(stamp, action)
	if !e.validRestart(backend, current, desired, action) {
		return errcode.RUN002
	}
	if err := e.checkRevisionFence(ctx, stamp, action.Ref); err != nil {
		return err
	}
	selector, err := meta.LabelSelectorAsSelector(current.Spec.Selector)
	if err != nil {
		return err
	}
	if _, err := e.kube.CoreV1().Pods(e.config.Namespace).List(ctx, meta.ListOptions{LabelSelector: selector.String(), Limit: 1}); err != nil {
		return err
	}
	label := desired.Spec.Template.Labels[instanceKey]
	if current.Spec.Template.Labels[instanceKey] != label || !matchesStamp(current, desired.ObjectMeta) {
		deployments := e.kube.AppsV1().Deployments(e.config.Namespace)
		// Keep ordinary convergence and restart under the same SSA field owner.
		if err := applyObject(ctx, deployments, desired, current, true); err != nil {
			return err
		}
		current, err = deployments.Get(ctx, desired.Name, meta.GetOptions{})
		if err != nil {
			return err
		}
		if !matchesStamp(current, desired.ObjectMeta) || current.Spec.Template.Labels[instanceKey] != label {
			return ErrStaleResource
		}
	}
	return e.waitRestart(ctx, current, selector.String(), strconv.FormatUint(action.RestartOrdinal, 10))
}

func (e *Executor) validRestart(backend *core.Service, current, desired *apps.Deployment, action runtime.KubernetesRevisionSpec) bool {
	if current == nil || current.Name != desired.Name || current.Spec.Selector == nil ||
		current.Annotations[revisionKey] != action.ExpectedActiveRevisionID.String() ||
		current.Spec.Replicas == nil || *current.Spec.Replicas != action.Replicas ||
		!e.allowedPod(&current.Spec.Template.Spec) || !e.allowedPod(&desired.Spec.Template.Spec) ||
		!maps.Equal(current.Spec.Template.Spec.NodeSelector, desired.Spec.Template.Spec.NodeSelector) ||
		!slices.EqualFunc(current.Spec.Template.Spec.Containers[0].Env, desired.Spec.Template.Spec.Containers[0].Env, func(a, b core.EnvVar) bool {
			return a.Name == b.Name && a.Value == b.Value
		}) ||
		current.Spec.Template.Spec.Containers[0].Image != desired.Spec.Template.Spec.Containers[0].Image {
		return false
	}
	if backend == nil {
		return len(portsForDeployment(current)) == 0
	}
	return allowedService(&backend.Spec) && backend.Annotations[switchKey] == "" &&
		backend.Spec.Selector[revisionKey] == action.ExpectedActiveRevisionID.String() &&
		maps.Equal(backend.Spec.Selector, current.Spec.Selector.MatchLabels)
}

func (e *Executor) waitRestart(ctx context.Context, expected *apps.Deployment, selector, ordinal string) error {
	ns := e.config.Namespace
	err := e.waitRollout(ctx, func(ctx context.Context) (bool, error) {
		current, err := e.kube.AppsV1().Deployments(ns).Get(ctx, expected.Name, meta.GetOptions{})
		if err != nil {
			return false, err
		}
		if current.UID != expected.UID || current.Generation != expected.Generation {
			return false, ErrStaleResource
		}
		if !deploymentReady(current) {
			return false, nil
		}
		pods, err := e.kube.CoreV1().Pods(ns).List(ctx, meta.ListOptions{LabelSelector: selector})
		if err != nil {
			return false, err
		}
		return restartPodsReady(pods.Items, *expected.Spec.Replicas, ordinal), nil
	})
	if ctx.Err() == nil && wait.Interrupted(err) {
		return errcode.New(errcode.RUN002, err)
	}
	return err
}

func restartPodsReady(pods []core.Pod, replicas int32, ordinal string) bool {
	if len(pods) != int(replicas) {
		return false
	}
	for _, pod := range pods {
		instance := pod.Labels[instanceKey]
		if instance == "" {
			instance = "0"
		}
		if instance != ordinal || pod.DeletionTimestamp != nil {
			return false
		}
	}
	return true
}

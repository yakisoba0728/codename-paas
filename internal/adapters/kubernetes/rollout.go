package kubernetes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"time"

	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

const (
	initialBindingKey = domain + "initial-binding"
	selectionFromKey  = domain + "selection-from"
	switchKey         = domain + "switch"
	failedSwitchKey   = domain + "failed-switch"
	drainKey          = domain + "draining"
	portHistoryKey    = domain + "service-port-history"
	// unboundRevision is a valid label value that no revision Pod carries.
	unboundRevision = "unbound"
)

type previousService struct {
	Selector  map[string]string  `json:"selector"`
	Ports     []core.ServicePort `json:"ports"`
	Revision  string             `json:"revision"`
	Candidate servingTarget      `json:"candidate"`
	VerifyBy  time.Time          `json:"verify_by"`
}

// shiftRevision changes only the Service. An existing published route must
// retain its backend reference, so its current port and host are read in place.
func (e *Executor) shiftRevision(ctx context.Context, stamp meta.ObjectMeta, action runtime.KubernetesRevisionSpec) error {
	services := e.kube.CoreV1().Services(e.config.Namespace)
	active, exists, err := readOwned(ctx, services, stamp)
	if err != nil {
		return err
	}
	if !exists {
		return e.bindFirstRevision(ctx, nil, stamp, action)
	}
	if err := checkShiftService(active, stamp, action.Ref.ID); err != nil {
		return err
	}
	if active.Annotations[initialBindingKey] != "" {
		return e.bindFirstRevision(ctx, active, stamp, action)
	}
	revision := action.RevisionID.String()
	pending := active.Annotations[switchKey] != ""
	if !pending && matchesStamp(active, stamp) && active.Spec.Selector[revisionKey] == revision {
		prior := ""
		if action.ExpectedActiveRevisionID != (runtime.ID{}) {
			prior = action.ExpectedActiveRevisionID.String()
		}
		if active.Annotations[selectionFromKey] != prior {
			return ErrStaleResource
		}
		return e.verifySelectedRevision(ctx, active, stamp, action)
	}
	// Decode a pending switch into a fresh value: previousService shares the
	// live selector map and port slice, which json.Unmarshal would overwrite.
	var previous previousService
	if pending {
		err = decodeAnnotation(active, switchKey, &previous)
	} else {
		previous, err = e.previousService(ctx, active, action.Ref)
	}
	if err != nil {
		return err
	}
	if action.ExpectedActiveRevisionID == (runtime.ID{}) || previous.Revision != action.ExpectedActiveRevisionID.String() {
		return ErrStaleResource
	}
	if !pending && previous.Revision == revision {
		if err := e.verifySelectedRevision(ctx, active, stamp, action); err != nil {
			return err
		}
		active.Annotations[selectionFromKey] = previous.Revision
		return e.stampActiveRevision(ctx, active, stamp, action.RevisionID)
	}
	route, err := e.stableRoute(ctx, stamp, previous.Ports)
	if err != nil {
		return err
	}
	route.Ref, route.RevisionID = action.Ref, action.RevisionID
	return e.switchRevision(ctx, active, stamp, route, action.Replicas)
}

func checkShiftService(active *core.Service, stamp meta.ObjectMeta, resource runtime.ID) error {
	if !allowedService(&active.Spec) {
		return ErrBackend
	}
	if active.Annotations[initialBindingKey] == "" && active.Spec.Selector[revisionKey] != "" &&
		!validSelector(resource, active.Spec.Selector, stamp.Labels) {
		return ErrStaleResource
	}
	return nil
}

// bindFirstRevision gives a resource that has never served its stable Service.
// Until the candidate serves, initialBindingKey keeps observation and routes
// off the Service. The connector Role cannot delete Services, so a failed
// binding is parked on a selector that matches no Pod and is reused by the
// next first binding.
func (e *Executor) bindFirstRevision(ctx context.Context, active *core.Service, stamp meta.ObjectMeta, action runtime.KubernetesRevisionSpec) error {
	if action.ExpectedActiveRevisionID != (runtime.ID{}) {
		return ErrStaleResource
	}
	if active != nil {
		if err := e.releaseUnboundService(ctx, active, stamp, action.RevisionID); err != nil {
			return err
		}
	}
	candidate, err := e.waitCandidate(ctx, stamp, action.Ref, action.RevisionID)
	if err != nil {
		return err
	}
	ports := portsForDeployment(candidate)
	if len(ports) == 0 || !e.allowedCandidate(candidate, stamp, action.Ref.ID, action.RevisionID) {
		return errcode.RUN002
	}
	target := deploymentTarget(candidate, action.Replicas)
	if !target.valid() {
		return errcode.RUN002
	}
	active, err = e.claimFirstBinding(ctx, active, stamp, candidate, ports, action.RevisionID.String())
	if err != nil {
		return err
	}
	route := runtime.KubernetesRouteSpec{Ref: action.Ref, RevisionID: action.RevisionID}
	if err := e.waitServing(ctx, active, route, target); err != nil {
		return e.parkFirstBinding(ctx, active, stamp, action.RevisionID, err)
	}
	delete(active.Annotations, initialBindingKey)
	if _, err := e.updateService(ctx, active); err != nil {
		return errcode.New(errcode.WORK002, err)
	}
	return nil
}

// releaseUnboundService keeps a failed revision rejected and removes any other
// candidate that an earlier first binding left unconfirmed.
func (e *Executor) releaseUnboundService(ctx context.Context, active *core.Service, stamp meta.ObjectMeta, revision runtime.ID) error {
	if active.Annotations[failedSwitchKey] == revision.String() {
		if !matchesStamp(active, stamp) {
			return errcode.RUN002
		}
		return e.finishFirstBindingRollback(ctx, active, stamp, revision)
	}
	pending := active.Annotations[initialBindingKey]
	if pending == revision.String() {
		return nil
	}
	abandoned, err := work.ParseID(pending)
	if err != nil || abandoned == (work.ID{}) {
		return ErrForeignResource
	}
	return e.deleteRevision(ctx, stamp, abandoned)
}

func (e *Executor) claimFirstBinding(ctx context.Context, active *core.Service, stamp meta.ObjectMeta, candidate *apps.Deployment, ports []core.ServicePort, revision string) (*core.Service, error) {
	if active == nil {
		desired := service(stamp, candidate, ports)
		desired.Annotations = maps.Clone(desired.Annotations)
		desired.Annotations[initialBindingKey] = revision
		return e.kube.CoreV1().Services(e.config.Namespace).Create(ctx, desired, meta.CreateOptions{FieldManager: manager})
	}
	if active.Annotations[initialBindingKey] == revision && matchesStamp(active, stamp) &&
		maps.Equal(active.Spec.Selector, candidate.Spec.Selector.MatchLabels) && apiequality.Semantic.DeepEqual(active.Spec.Ports, ports) {
		return active, nil
	}
	next := active.DeepCopy()
	next.Spec.Selector, next.Spec.Ports = maps.Clone(candidate.Spec.Selector.MatchLabels), ports
	next.Annotations[initialBindingKey] = revision
	next.Annotations[generationKey] = stamp.Annotations[generationKey]
	next.Annotations[fenceKey] = stamp.Annotations[fenceKey]
	delete(next.Annotations, failedSwitchKey)
	return e.updateService(ctx, next)
}

// parkFirstBinding withdraws the unconfirmed endpoints without deleting the
// Service, then removes the failed candidate.
func (e *Executor) parkFirstBinding(caller context.Context, active *core.Service, stamp meta.ObjectMeta, revision runtime.ID, cause error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(caller), e.rolloutTimeout())
	defer cancel()
	parked := active.DeepCopy()
	parked.Spec.Selector[revisionKey] = unboundRevision
	parked.Annotations[failedSwitchKey] = revision.String()
	parked, err := e.updateService(ctx, parked)
	if err != nil {
		return errcode.New(errcode.WORK002, errors.Join(cause, err))
	}
	if err := e.finishFirstBindingRollback(ctx, parked, stamp, revision); !errors.Is(err, errcode.RUN002) {
		return err
	}
	return errcode.New(errcode.RUN002, cause)
}

func (e *Executor) finishFirstBindingRollback(ctx context.Context, parked *core.Service, stamp meta.ObjectMeta, revision runtime.ID) error {
	if parked.Spec.Selector[revisionKey] != unboundRevision {
		return errcode.WORK002
	}
	if err := e.deleteRevision(ctx, stamp, revision); err != nil {
		return errcode.New(errcode.WORK002, fmt.Errorf("retire failed first candidate: %w", err))
	}
	return errcode.RUN002
}

func (e *Executor) verifySelectedRevision(ctx context.Context, active *core.Service, stamp meta.ObjectMeta, action runtime.KubernetesRevisionSpec) error {
	candidate, err := e.waitCandidate(ctx, stamp, action.Ref, action.RevisionID)
	if err != nil {
		return err
	}
	route, err := e.stableRoute(ctx, stamp, active.Spec.Ports)
	if err != nil {
		return err
	}
	route.Ref, route.RevisionID = action.Ref, action.RevisionID
	if err := e.waitServing(ctx, active, route, deploymentTarget(candidate, action.Replicas)); err != nil {
		return errcode.New(errcode.WORK002, err)
	}
	return nil
}

func (e *Executor) stableRoute(ctx context.Context, stamp meta.ObjectMeta, ports []core.ServicePort) (runtime.KubernetesRouteSpec, error) {
	host, port, err := e.stableRouteBackend(ctx, stamp)
	if err != nil || host == "" {
		return runtime.KubernetesRouteSpec{}, err
	}
	for _, candidate := range ports {
		if candidate.Port == port && port > 0 && port <= 65535 {
			return runtime.KubernetesRouteSpec{
				Profile: e.config.Profile, Hostname: host, PortName: candidate.Name, Port: uint16(port),
			}, nil
		}
	}
	return runtime.KubernetesRouteSpec{}, errcode.REQ006
}

func (e *Executor) stableRouteBackend(ctx context.Context, stamp meta.ObjectMeta) (runtime.ApprovedHostname, int32, error) {
	if e.config.Profile == runtime.ProfileIngress {
		return e.stableIngressBackend(ctx, stamp)
	}
	route, found, err := readOwned(ctx, e.gateway.HTTPRoutes(e.config.Namespace), stamp)
	if err != nil {
		return "", 0, err
	}
	if !found {
		return "", 0, nil
	}
	if len(route.Spec.Hostnames) != 1 || len(route.Spec.Rules) != 1 || len(route.Spec.Rules[0].BackendRefs) != 1 {
		return "", 0, ErrBackend
	}
	backend := route.Spec.Rules[0].BackendRefs[0]
	if backend.Port == nil {
		return "", 0, ErrBackend
	}
	return runtime.ApprovedHostname(route.Spec.Hostnames[0]), int32(*backend.Port), nil
}

func (e *Executor) stableIngressBackend(ctx context.Context, stamp meta.ObjectMeta) (runtime.ApprovedHostname, int32, error) {
	ingress, found, err := readOwned(ctx, e.kube.NetworkingV1().Ingresses(e.config.Namespace), stamp)
	if err != nil {
		return "", 0, err
	}
	if !found {
		return "", 0, nil
	}
	if len(ingress.Spec.Rules) != 1 {
		return "", 0, ErrBackend
	}
	rule := ingress.Spec.Rules[0]
	if rule.HTTP == nil || len(rule.HTTP.Paths) != 1 || rule.HTTP.Paths[0].Backend.Service == nil {
		return "", 0, ErrBackend
	}
	return runtime.ApprovedHostname(rule.Host), rule.HTTP.Paths[0].Backend.Service.Port.Number, nil
}

func (e *Executor) switchRevision(ctx context.Context, active *core.Service, stamp meta.ObjectMeta, action runtime.KubernetesRouteSpec, replicas int32) error {
	revision := action.RevisionID.String()
	if active.Annotations[failedSwitchKey] == revision && active.Annotations[switchKey] != "" {
		return e.finishRollback(ctx, active, stamp, action)
	}
	if active.Annotations[failedSwitchKey] == revision {
		return errcode.RUN002
	}
	if action.Hostname != "" && !e.sameRoute(ctx, stamp, active, action) {
		return errcode.REQ006
	}
	if action.Hostname != "" && e.config.Probe == nil {
		return errcode.RUN002
	}
	if active.Annotations[switchKey] == "" {
		candidate, err := e.waitCandidate(ctx, stamp, action.Ref, action.RevisionID)
		if err != nil {
			return err
		}
		active, err = e.selectCandidate(ctx, active, candidate, action, replicas)
		if err != nil {
			return err
		}
	}
	if active.Spec.Selector[revisionKey] != revision {
		return errcode.WORK002
	}
	var previous previousService
	if err := decodeAnnotation(active, switchKey, &previous); err != nil {
		return errcode.New(errcode.WORK002, err)
	}
	verify, cancel := context.WithDeadline(ctx, previous.VerifyBy)
	defer cancel()
	if !previous.Candidate.valid() || previous.Candidate.Replicas != replicas ||
		e.waitServing(verify, active, action, previous.Candidate) != nil || verify.Err() != nil {
		return e.rollbackSwitch(active, stamp, action, ctx)
	}

	return e.commitSwitch(ctx, active)
}

func (e *Executor) sameRoute(ctx context.Context, stamp meta.ObjectMeta, active *core.Service, action runtime.KubernetesRouteSpec) bool {
	port, err := servicePort(active.Spec.Ports, action)
	if err != nil || action.Port != 0 && action.Port != port {
		return false
	}
	if action.Profile == runtime.ProfileIngress {
		route, exists, err := readOwned(ctx, e.kube.NetworkingV1().Ingresses(e.config.Namespace), stamp)
		if err != nil || !exists || len(route.Spec.Rules) != 1 {
			return false
		}
		rule := route.Spec.Rules[0]
		if rule.Host != string(action.Hostname) || rule.HTTP == nil || len(rule.HTTP.Paths) != 1 {
			return false
		}
		service := rule.HTTP.Paths[0].Backend.Service
		return service != nil && service.Name == active.Name && service.Port.Number == int32(port)
	}
	route, exists, err := readOwned(ctx, e.gateway.HTTPRoutes(e.config.Namespace), stamp)
	if err != nil || !exists || len(route.Spec.Hostnames) != 1 || string(route.Spec.Hostnames[0]) != string(action.Hostname) ||
		len(route.Spec.Rules) != 1 || len(route.Spec.Rules[0].BackendRefs) != 1 {
		return false
	}
	ref := route.Spec.Rules[0].BackendRefs[0]
	return ref.Namespace == nil && string(ref.Name) == active.Name && ref.Port != nil && int32(*ref.Port) == int32(port)
}

func (e *Executor) waitCandidate(ctx context.Context, stamp meta.ObjectMeta, ref runtime.ResourceRef, revision runtime.ID) (*apps.Deployment, error) {
	deployments := e.kube.AppsV1().Deployments(e.config.Namespace)
	stamp.Name = revisionDeploymentName(ref.ID, revision)
	var candidate *apps.Deployment
	err := e.waitRollout(ctx, func(ctx context.Context) (bool, error) {
		current, exists, err := readOwned(ctx, deployments, stamp)
		if err != nil || !exists {
			return false, err
		}
		// The candidate keeps the stamp of the work that prepared it; only a
		// later work's candidate is stale for this one.
		made, err := ownedStamp(current, &stamp)
		if err != nil || made.Generation > ref.Generation || made.Fence > ref.Fence || current.Labels[revisionKey] != revision.String() {
			return false, ErrStaleResource
		}
		candidate = current
		return deploymentReady(candidate), nil
	})
	if err != nil {
		return nil, errcode.New(errcode.RUN002, err)
	}
	return candidate, nil
}

func (e *Executor) selectCandidate(ctx context.Context, active *core.Service, candidate *apps.Deployment, action runtime.KubernetesRouteSpec, replicas int32) (*core.Service, error) {
	next := active.DeepCopy()
	stamp := e.metadata(action.Ref)
	if !e.allowedCandidate(candidate, stamp, action.Ref.ID, action.RevisionID) {
		return nil, ErrForeignResource
	}
	previous, err := e.previousService(ctx, active, action.Ref)
	if err != nil {
		return nil, err
	}
	history := map[string]int32{}
	if err := decodeAnnotation(active, portHistoryKey, &history); err != nil {
		return nil, err
	}
	for _, port := range active.Spec.Ports {
		history[port.Name] = port.Port
	}
	ports := portsForDeployment(candidate)
	for i := range ports {
		port := &ports[i]
		if number, seen := history[port.Name]; seen {
			port.Port = number
		}
	}
	if len(ports) == 0 {
		return nil, errcode.REQ006
	}
	if action.Hostname != "" || action.PortName != "" {
		if _, err := servicePort(ports, action); err != nil {
			return nil, err
		}
	}
	previous.Candidate = deploymentTarget(candidate, replicas)
	previous.VerifyBy = time.Now().Add(e.rolloutTimeout()).UTC()
	if err := encodeAnnotation(next, switchKey, previous); err != nil {
		return nil, err
	}
	next.Spec.Ports = ports
	next.Spec.Selector = candidate.Spec.Selector.MatchLabels
	next.Annotations[generationKey] = stamp.Annotations[generationKey]
	next.Annotations[fenceKey] = stamp.Annotations[fenceKey]
	delete(next.Annotations, failedSwitchKey)
	return e.updateService(ctx, next)
}

func (e *Executor) allowedCandidate(candidate *apps.Deployment, stamp meta.ObjectMeta, resource, revision runtime.ID) bool {
	expected := revisionPodLabels(resource, revision, stamp.Labels)
	return candidate.Spec.Selector != nil && len(candidate.Spec.Selector.MatchExpressions) == 0 &&
		maps.Equal(candidate.Spec.Selector.MatchLabels, expected) && e.allowedPod(&candidate.Spec.Template.Spec)
}

func (e *Executor) previousService(ctx context.Context, active *core.Service, ref runtime.ResourceRef) (previousService, error) {
	revision := active.Spec.Selector[revisionKey]
	if revision == "" {
		stamp := e.metadata(ref)
		legacy, found, err := readOwned(ctx, e.kube.AppsV1().Deployments(e.config.Namespace), stamp)
		if err != nil {
			return previousService{}, err
		}
		if !found {
			return previousService{}, ErrBackend
		}
		revision = legacy.Annotations[revisionKey]
	}
	if id, err := work.ParseID(revision); err != nil || id == (work.ID{}) {
		return previousService{}, ErrForeignResource
	}
	return previousService{Revision: revision, Selector: active.Spec.Selector, Ports: active.Spec.Ports}, nil
}

func (e *Executor) commitSwitch(ctx context.Context, active *core.Service) error {
	var previous previousService
	draining := map[string]time.Time{}
	history := map[string]int32{}
	if err := errors.Join(decodeAnnotation(active, switchKey, &previous), decodeAnnotation(active, drainKey, &draining),
		decodeAnnotation(active, portHistoryKey, &history)); err != nil {
		return err
	}
	for _, ports := range [][]core.ServicePort{previous.Ports, active.Spec.Ports} {
		for _, port := range ports {
			history[port.Name] = port.Port
		}
	}
	draining[previous.Revision] = time.Now().UTC()
	delete(draining, active.Spec.Selector[revisionKey])
	if err := errors.Join(encodeAnnotation(active, drainKey, draining), encodeAnnotation(active, portHistoryKey, history)); err != nil {
		return err
	}
	active.Annotations[selectionFromKey] = previous.Revision
	delete(active.Annotations, switchKey)
	_, err := e.updateService(ctx, active)
	return err
}

func (e *Executor) rollbackSwitch(active *core.Service, stamp meta.ObjectMeta, action runtime.KubernetesRouteSpec, caller context.Context) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(caller), e.rolloutTimeout()+5*time.Second)
	defer cancel()
	var previous previousService
	if err := decodeAnnotation(active, switchKey, &previous); err != nil {
		return errcode.New(errcode.WORK002, err)
	}
	active.Spec.Selector, active.Spec.Ports = previous.Selector, previous.Ports
	active.Annotations[failedSwitchKey] = action.RevisionID.String()
	restored, err := e.updateService(ctx, active)
	if err != nil {
		return errcode.New(errcode.WORK002, err)
	}
	return e.finishRollback(ctx, restored, stamp, action)
}

func (e *Executor) finishRollback(ctx context.Context, restored *core.Service, stamp meta.ObjectMeta, action runtime.KubernetesRouteSpec) error {
	var previous previousService
	if err := decodeAnnotation(restored, switchKey, &previous); err != nil {
		return errcode.New(errcode.WORK002, err)
	}
	prior, err := work.ParseID(previous.Revision)
	if err != nil {
		return errcode.New(errcode.WORK002, err)
	}
	deployment, err := e.revisionDeployment(ctx, stamp, prior)
	if err != nil || deployment == nil || deployment.Spec.Replicas == nil {
		return errcode.New(errcode.WORK002, err)
	}
	restore := action
	restore.RevisionID = prior
	if err := e.waitServing(ctx, restored, restore, deploymentTarget(deployment, *deployment.Spec.Replicas)); err != nil {
		return errcode.New(errcode.WORK002, fmt.Errorf("verify restored Service: %w", err))
	}
	if err := e.deleteRevision(ctx, stamp, action.RevisionID); err != nil {
		return errcode.New(errcode.WORK002, fmt.Errorf("retire failed candidate: %w", err))
	}
	delete(restored.Annotations, switchKey)
	if _, err := e.updateService(ctx, restored); err != nil {
		return errcode.New(errcode.WORK002, err)
	}
	return errcode.RUN002
}

func encodeAnnotation[T any](service *core.Service, key string, value T) error {
	raw, err := json.Marshal(value)
	if err == nil {
		service.Annotations[key] = string(raw)
	}
	return err
}

func decodeAnnotation[T any](service *core.Service, key string, dest *T) error {
	if raw := service.Annotations[key]; raw != "" {
		return json.Unmarshal([]byte(raw), dest)
	}
	return nil
}

func (e *Executor) updateService(ctx context.Context, service *core.Service) (*core.Service, error) {
	return e.kube.CoreV1().Services(e.config.Namespace).Update(ctx, service, meta.UpdateOptions{FieldManager: manager})
}

func (e *Executor) waitServing(ctx context.Context, service *core.Service, action runtime.KubernetesRouteSpec, target servingTarget) error {
	expected := runtime.ExpectedService{Resource: action.Ref, Revision: action.RevisionID, Path: "/"}
	return e.waitRollout(ctx, func(ctx context.Context) (bool, error) {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if action.Hostname != "" {
			routed, err := e.currentRoute(ctx, service, action)
			if err != nil || !routed {
				return false, err
			}
		}
		return retryServing(e.serving(ctx, service, target, action.Hostname, expected))
	})
}

func (e *Executor) currentRoute(ctx context.Context, service *core.Service, action runtime.KubernetesRouteSpec) (bool, error) {
	capability, gw, err := e.capabilities(ctx, e.config.Target, false)
	if err != nil || len(capability.Diagnostics) != 0 || !capability.AllowsKubernetesHostname(action.Hostname) {
		return false, err
	}
	host, _, err := e.routeStatus(ctx, e.metadata(action.Ref), gw, service)
	return host == action.Hostname, err
}

func (e *Executor) rolloutTimeout() time.Duration {
	if e.config.RolloutTimeout > 0 {
		return e.config.RolloutTimeout
	}
	return 45 * time.Second
}

func (e *Executor) waitRollout(ctx context.Context, check wait.ConditionWithContextFunc) error {
	return wait.PollUntilContextTimeout(ctx, 200*time.Millisecond, e.rolloutTimeout(), true, check)
}

func (e *Executor) revisionDeployment(ctx context.Context, stamp meta.ObjectMeta, revision runtime.ID) (*apps.Deployment, error) {
	deployments := e.kube.AppsV1().Deployments(e.config.Namespace)
	legacyName := stamp.Name
	ref, err := work.ParseID(stamp.Labels[domain+"resource"])
	if err != nil {
		return nil, err
	}
	stamp.Name = revisionDeploymentName(ref, revision)
	stamp.Labels = maps.Clone(stamp.Labels)
	stamp.Labels[revisionKey] = revision.String()
	deployment, exists, err := readOwned(ctx, deployments, stamp)
	if exists || err != nil {
		return deployment, err
	}
	stamp.Name = legacyName
	delete(stamp.Labels, revisionKey)
	deployment, exists, err = readOwned(ctx, deployments, stamp)
	if !exists || err != nil || deployment.Annotations[revisionKey] != revision.String() {
		return nil, err
	}
	return deployment, nil
}

func (e *Executor) retireRevision(ctx context.Context, action runtime.KubernetesRetirementSpec) error {
	stamp := e.metadata(action.Ref)
	active, found, err := readOwned(ctx, e.kube.CoreV1().Services(e.config.Namespace), stamp)
	if err != nil {
		return err
	}
	if !found {
		return e.retireWorker(ctx, stamp, action)
	}
	draining := map[string]time.Time{}
	if err := decodeAnnotation(active, drainKey, &draining); err != nil {
		return err
	}
	revision := action.RevisionID.String()
	started := draining[revision]
	if started.IsZero() || active.Spec.Selector[revisionKey] == revision || active.Annotations[switchKey] != "" ||
		time.Now().Before(started.Add(action.DrainTimeout)) {
		return errcode.RUN002
	}
	return e.deleteRevision(ctx, stamp, action.RevisionID)
}

func (e *Executor) deleteRevision(ctx context.Context, stamp meta.ObjectMeta, revision runtime.ID) error {
	deployment, err := e.revisionDeployment(ctx, stamp, revision)
	if err != nil || deployment == nil {
		return err
	}
	err = e.kube.AppsV1().Deployments(e.config.Namespace).Delete(ctx, deployment.Name, meta.DeleteOptions{
		Preconditions:     &meta.Preconditions{UID: &deployment.UID, ResourceVersion: &deployment.ResourceVersion},
		PropagationPolicy: new(meta.DeletePropagationBackground),
	})
	if apierrors.IsNotFound(err) {
		return nil
	}
	return err
}

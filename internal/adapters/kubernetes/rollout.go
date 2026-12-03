package kubernetes

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	discovery "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/wait"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

const (
	selectionFromKey = domain + "selection-from"
	switchKey        = domain + "switch"
	failedSwitchKey  = domain + "failed-switch"
	drainKey         = domain + "draining"
	portHistoryKey   = domain + "service-port-history"
)

type previousService struct {
	Selector map[string]string  `json:"selector"`
	Ports    []core.ServicePort `json:"ports"`
	Revision string             `json:"revision"`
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
		return e.bindFirstRevision(ctx, stamp, action)
	}
	if !allowedService(&active.Spec) {
		return ErrBackend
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
		return nil
	}
	previous, err := e.previousService(ctx, active, action.Ref)
	if pending {
		err = decodeAnnotation(active, switchKey, &previous)
	}
	if err != nil {
		return err
	}
	if action.ExpectedActiveRevisionID == (runtime.ID{}) || previous.Revision != action.ExpectedActiveRevisionID.String() {
		return ErrStaleResource
	}
	if !pending && previous.Revision == revision {
		if _, err := e.waitCandidate(ctx, stamp, action.Ref, action.RevisionID); err != nil {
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
	return e.switchRevision(ctx, active, stamp, route)
}

func (e *Executor) bindFirstRevision(ctx context.Context, stamp meta.ObjectMeta, action runtime.KubernetesRevisionSpec) error {
	if action.ExpectedActiveRevisionID != (runtime.ID{}) {
		return ErrStaleResource
	}
	candidate, err := e.waitCandidate(ctx, stamp, action.Ref, action.RevisionID)
	if err != nil {
		return err
	}
	ports := portsForDeployment(candidate)
	if len(ports) == 0 || !e.allowedCandidate(candidate, stamp, action.Ref.ID, action.RevisionID) {
		return errcode.RUN002
	}
	_, err = e.kube.CoreV1().Services(e.config.Namespace).Create(ctx, service(stamp, candidate, ports), meta.CreateOptions{FieldManager: manager})
	return err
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

func (e *Executor) switchRevision(ctx context.Context, active *core.Service, stamp meta.ObjectMeta, action runtime.KubernetesRouteSpec) error {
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
	candidate, err := e.waitCandidate(ctx, stamp, action.Ref, action.RevisionID)
	if err != nil {
		return err
	}
	if active.Annotations[switchKey] == "" {
		active, err = e.selectCandidate(ctx, active, candidate, action)
		if err != nil {
			return err
		}
	}
	if active.Spec.Selector[revisionKey] != revision {
		return errcode.WORK002
	}
	if err := e.waitServing(ctx, active, action, candidate.Name, *candidate.Spec.Replicas); err != nil {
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
		if !matchesStamp(current, stamp) || current.Labels[revisionKey] != revision.String() {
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

func (e *Executor) selectCandidate(ctx context.Context, active *core.Service, candidate *apps.Deployment, action runtime.KubernetesRouteSpec) (*core.Service, error) {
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
	if err != nil || deployment == nil || !deploymentReady(deployment) {
		return errcode.New(errcode.WORK002, err)
	}
	restore := action
	restore.RevisionID = prior
	if err := e.waitServing(ctx, restored, restore, deployment.Name, *deployment.Spec.Replicas); err != nil {
		return errcode.New(errcode.WORK002, err)
	}
	if err := e.deleteRevision(ctx, stamp, action.RevisionID); err != nil {
		return errcode.New(errcode.WORK002, err)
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

func (e *Executor) waitServing(ctx context.Context, service *core.Service, action runtime.KubernetesRouteSpec, deployment string, replicas int32) error {
	if e.config.Probe == nil {
		return errcode.RUN002
	}
	return e.waitRollout(ctx, func(ctx context.Context) (bool, error) {
		ready, err := e.endpointsReady(ctx, service, deployment, replicas)
		if !ready || err != nil || action.Hostname == "" {
			return ready, err
		}
		capability, gw, err := e.capabilities(ctx, e.config.Target, false)
		if err != nil || len(capability.Diagnostics) != 0 || !capability.AllowsKubernetesHostname(action.Hostname) {
			return false, err
		}
		host, _, err := e.routeStatus(ctx, e.metadata(action.Ref), gw)
		if err != nil || host != action.Hostname {
			return false, err
		}
		probe, err := e.config.Probe.ProbePublic(ctx, host, runtime.ExpectedService{
			Resource: action.Ref, Revision: action.RevisionID, Path: "/",
		})
		return err == nil && probe.Reachable && probe.Revision == action.RevisionID && probe.TLSValid && probe.StatusCode >= 200 && probe.StatusCode < 500, nil
	})
}

func (e *Executor) endpointsReady(ctx context.Context, service *core.Service, deployment string, replicas int32) (bool, error) {
	slicesForService, err := e.kube.DiscoveryV1().EndpointSlices(e.config.Namespace).List(ctx, meta.ListOptions{
		LabelSelector: labels.SelectorFromSet(labels.Set{discovery.LabelServiceName: service.Name}).String(),
	})
	if err != nil {
		return false, err
	}
	pods := map[string]struct{}{}
	for _, slice := range slicesForService.Items {
		if !slices.ContainsFunc(slice.OwnerReferences, func(ref meta.OwnerReference) bool { return ref.UID == service.UID && ref.Kind == "Service" }) {
			return false, ErrForeignResource
		}
		for _, endpoint := range slice.Endpoints {
			ref := endpoint.TargetRef
			if endpoint.Conditions.Ready == nil || !*endpoint.Conditions.Ready || ref == nil ||
				ref.Kind != "Pod" || ref.Namespace != service.Namespace || !strings.HasPrefix(ref.Name, deployment+"-") {
				return false, nil
			}
			pods[ref.Name] = struct{}{}
		}
	}
	return len(pods) == int(replicas), nil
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

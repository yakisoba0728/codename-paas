package kubernetes

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"

	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	networking "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	kuberuntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/client-go/util/csaupgrade"
	gateway "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

const (
	generationKey    = domain + "generation"
	fenceKey         = domain + "fence"
	revisionKey      = domain + "revision"
	instanceKey      = domain + "instance"
	bootstrapManager = manager + "-bootstrap"
)

type resourceClient[T object] interface {
	Get(context.Context, string, meta.GetOptions) (T, error)
	Create(context.Context, T, meta.CreateOptions) (T, error)
	Patch(context.Context, string, types.PatchType, []byte, meta.PatchOptions, ...string) (T, error)
}

type object interface {
	meta.Object
	kuberuntime.Object
}

func (e *Executor) metadata(ref runtime.ResourceRef) meta.ObjectMeta {
	return meta.ObjectMeta{
		Name: "cn-" + ref.ID.String(), Namespace: e.config.Namespace,
		Labels: map[string]string{
			managedBy: manager, domain + "installation": e.config.Installation.String(),
			domain + "target": e.config.Target.TargetID.String(), domain + "resource": ref.ID.String(),
		},
		Annotations: map[string]string{
			generationKey: strconv.FormatUint(uint64(ref.Generation), 10),
			fenceKey:      strconv.FormatUint(uint64(ref.Fence), 10),
		},
	}
}

func ownedStamp(current, desired meta.Object) (runtime.ResourceRef, error) {
	for key, value := range desired.GetLabels() {
		if current.GetLabels()[key] != value {
			return runtime.ResourceRef{}, ErrForeignResource
		}
	}
	annotations := current.GetAnnotations()
	generation, genErr := strconv.ParseUint(annotations[generationKey], 10, 64)
	fence, fenceErr := strconv.ParseUint(annotations[fenceKey], 10, 64)
	ref, idErr := work.ParseID(current.GetLabels()[domain+"resource"])
	if genErr != nil || fenceErr != nil || idErr != nil || generation == 0 || fence == 0 {
		return runtime.ResourceRef{}, ErrForeignResource
	}
	return runtime.ResourceRef{ID: ref, Generation: work.Generation(generation), Fence: work.ResourceFence(fence)}, nil
}

func ownership(current, desired meta.Object) error {
	actual, err := ownedStamp(current, desired)
	if err != nil {
		return err
	}
	generation, genErr := strconv.ParseUint(desired.GetAnnotations()[generationKey], 10, 64)
	fence, fenceErr := strconv.ParseUint(desired.GetAnnotations()[fenceKey], 10, 64)
	if genErr != nil || fenceErr != nil || uint64(actual.Generation) > generation ||
		uint64(actual.Fence) > fence || current.GetDeletionTimestamp() != nil {
		return ErrStaleResource
	}
	return nil
}

func matchesStamp(current meta.Object, desired meta.ObjectMeta) bool {
	return ownership(current, &desired) == nil && current.GetAnnotations()[generationKey] == desired.Annotations[generationKey] &&
		current.GetAnnotations()[fenceKey] == desired.Annotations[fenceKey]
}

func readOwned[T object](ctx context.Context, client resourceClient[T], wanted meta.ObjectMeta) (T, bool, error) {
	current, err := client.Get(ctx, wanted.Name, meta.GetOptions{})
	if apierrors.IsNotFound(err) {
		return current, false, nil
	}
	if err != nil {
		return current, false, err
	}
	return current, true, ownership(current, &wanted)
}

func applyObject[T object](ctx context.Context, client resourceClient[T], desired, current T, exists bool) error {
	if !exists {
		// Only POST can claim a new name without adopting an object created after GET.
		created, err := client.Create(ctx, desired, meta.CreateOptions{FieldManager: bootstrapManager})
		if err != nil {
			return err
		}
		if err := ownership(created, desired); err != nil {
			return errors.New("resource ownership changed during Kubernetes admission")
		}
		current = created
	}
	if current.GetResourceVersion() == "" {
		return errors.New("missing resourceVersion in Kubernetes response")
	}
	current, err := migrateBootstrapFields(ctx, client, current)
	if err != nil {
		return err
	}
	desired.SetResourceVersion(current.GetResourceVersion())
	fields, err := kuberuntime.DefaultUnstructuredConverter.ToUnstructured(desired)
	if err != nil {
		return err
	}
	delete(fields, "status")
	payload, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	_, err = client.Patch(ctx, desired.GetName(), types.ApplyPatchType, payload, meta.PatchOptions{FieldManager: manager})
	return err
}

func migrateBootstrapFields[T object](ctx context.Context, client resourceClient[T], current T) (T, error) {
	// Convert only the fields we owned during creation, with the same optimistic version guard as SSA.
	patch, err := csaupgrade.UpgradeManagedFieldsPatch(current, sets.New(bootstrapManager), manager)
	if err != nil || len(patch) == 0 {
		return current, err
	}
	return client.Patch(ctx, current.GetName(), types.JSONPatchType, patch, meta.PatchOptions{FieldManager: manager})
}

func (e *Executor) applyRevision(ctx context.Context, action runtime.KubernetesRevisionSpec) error {
	deployments := e.kube.AppsV1().Deployments(e.config.Namespace)
	services := e.kube.CoreV1().Services(e.config.Namespace)
	stamp := e.metadata(action.Ref)
	if action.Stage == runtime.KubernetesShift {
		return e.shiftRevision(ctx, stamp, action)
	}
	active, hasService, err := readOwned(ctx, services, stamp)
	if err != nil {
		return err
	}
	if hasService && (!allowedService(&active.Spec) ||
		active.Annotations[initialBindingKey] != "" && action.Stage != runtime.KubernetesPrepare) {
		return errcode.RUN002
	}
	if hasService && active.Annotations[switchKey] != "" {
		if matchesStamp(active, stamp) && active.Spec.Selector[revisionKey] == action.RevisionID.String() {
			return nil
		}
		return errcode.WORK002
	}
	if err := e.checkRevisionFence(ctx, stamp, action.Ref); err != nil {
		return err
	}
	desired := e.deployment(stamp, action)
	current, exists, err := readOwned(ctx, deployments, desired.ObjectMeta)
	if err != nil {
		return err
	}
	if !e.allowedPod(&desired.Spec.Template.Spec) || exists && !e.allowedPod(&current.Spec.Template.Spec) {
		return errcode.RUN002
	}
	if err := applyObject(ctx, deployments, desired, current, exists); err != nil {
		return err
	}
	if action.Stage == runtime.KubernetesPrepare {
		return nil
	}
	ports := portsForDeployment(desired)
	if hasService {
		return e.stampActiveRevision(ctx, active, stamp, action.RevisionID)
	}
	if len(ports) == 0 {
		return nil
	}
	_, err = services.Create(ctx, service(stamp, desired, ports), meta.CreateOptions{FieldManager: manager})
	return err
}

func (e *Executor) stampActiveRevision(ctx context.Context, active *core.Service, stamp meta.ObjectMeta, revision runtime.ID) error {
	if active.Spec.Selector[revisionKey] != revision.String() || matchesStamp(active, stamp) {
		return nil
	}
	active.Annotations[generationKey] = stamp.Annotations[generationKey]
	active.Annotations[fenceKey] = stamp.Annotations[fenceKey]
	_, err := e.updateService(ctx, active)
	return err
}

func (e *Executor) checkRevisionFence(ctx context.Context, stamp meta.ObjectMeta, ref runtime.ResourceRef) error {
	deployments, err := e.kube.AppsV1().Deployments(e.config.Namespace).List(ctx, meta.ListOptions{
		LabelSelector: labels.SelectorFromSet(stamp.Labels).String(),
	})
	if err != nil {
		return err
	}
	for _, current := range deployments.Items {
		actual, err := ownedStamp(&current, &stamp)
		if err != nil {
			return err
		}
		if actual.Generation > ref.Generation || actual.Fence > ref.Fence {
			return ErrStaleResource
		}
	}
	return nil
}

func revisionDeploymentName(resource, revision runtime.ID) string {
	digest := sha256.Sum256(append(resource[:], revision[:]...))
	return fmt.Sprintf("cn-%x", digest[:20])
}

func allowedService(spec *core.ServiceSpec) bool {
	return spec.Type == core.ServiceTypeClusterIP && len(spec.ExternalIPs) == 0
}

func (e *Executor) allowedPod(spec *core.PodSpec) bool {
	return spec.ServiceAccountName == e.config.WorkloadServiceAccount && spec.AutomountServiceAccountToken != nil &&
		!*spec.AutomountServiceAccountToken && len(spec.Volumes) == 0 && len(spec.InitContainers) == 0 &&
		len(spec.EphemeralContainers) == 0 && len(spec.Containers) == 1 &&
		spec.NodeName == "" && spec.Affinity == nil && len(spec.Tolerations) == 0 && len(spec.ImagePullSecrets) == 0 &&
		len(spec.Containers[0].EnvFrom) == 0 && !slices.ContainsFunc(spec.Containers[0].Env, func(env core.EnvVar) bool {
		return env.ValueFrom != nil
	})
}

func revisionPodLabels(resource, revision runtime.ID, ownership map[string]string) map[string]string {
	labels := maps.Clone(ownership)
	delete(labels, domain+"resource")
	labels[domain+"app-service"] = resource.String()
	labels[revisionKey] = revision.String()
	return labels
}

func (e *Executor) deployment(stamp meta.ObjectMeta, action runtime.KubernetesRevisionSpec) *apps.Deployment {
	stamp.Name = revisionDeploymentName(action.Ref.ID, action.RevisionID)
	stamp.Annotations = maps.Clone(stamp.Annotations)
	stamp.Annotations[revisionKey] = action.RevisionID.String()
	stamp.Labels = maps.Clone(stamp.Labels)
	stamp.Labels[revisionKey] = action.RevisionID.String()
	podLabels := revisionPodLabels(action.Ref.ID, action.RevisionID, stamp.Labels)
	var environment []core.EnvVar
	for _, entry := range action.Environment {
		environment = append(environment, core.EnvVar{Name: entry.Key, Value: entry.Value})
	}
	var selector map[string]string
	if len(action.RequiredNodeLabels) != 0 {
		selector = make(map[string]string, len(action.RequiredNodeLabels))
		for _, label := range action.RequiredNodeLabels {
			selector[label.Key] = label.Value
		}
	}
	templateLabels := maps.Clone(podLabels)
	if action.RestartOrdinal != 0 {
		templateLabels[instanceKey] = strconv.FormatUint(action.RestartOrdinal, 10)
	}
	ports := containerPorts(action)
	var probe *core.Probe
	if len(ports) > 0 {
		probe = readinessProbe(action.Readiness)
		if probe.HTTPGet != nil {
			probe.HTTPGet.Port = intstr.FromString(ports[0].Name)
		} else {
			probe.TCPSocket.Port = intstr.FromString(ports[0].Name)
		}
	}
	return &apps.Deployment{
		TypeMeta: meta.TypeMeta{APIVersion: "apps/v1", Kind: "Deployment"}, ObjectMeta: stamp,
		Spec: apps.DeploymentSpec{
			Replicas: new(action.Replicas),
			Strategy: rollingStrategy(),
			Selector: &meta.LabelSelector{MatchLabels: podLabels},
			Template: core.PodTemplateSpec{
				ObjectMeta: meta.ObjectMeta{Labels: templateLabels, Annotations: map[string]string{revisionKey: action.RevisionID.String()}},
				Spec: core.PodSpec{
					ServiceAccountName:           e.config.WorkloadServiceAccount,
					NodeSelector:                 selector,
					AutomountServiceAccountToken: new(false),
					EnableServiceLinks:           new(false),
					SecurityContext: &core.PodSecurityContext{
						RunAsNonRoot: new(true), RunAsUser: new(int64(runtime.WorkloadUID)), RunAsGroup: new(int64(runtime.WorkloadGID)),
						SeccompProfile: &core.SeccompProfile{Type: core.SeccompProfileTypeRuntimeDefault},
					},
					Containers: []core.Container{{
						Name: "app", Image: action.Repository + "@sha256:" + action.Digest.String(),
						Ports: ports, Env: environment,
						SecurityContext: &core.SecurityContext{
							AllowPrivilegeEscalation: new(false), ReadOnlyRootFilesystem: new(true), Capabilities: &core.Capabilities{Drop: []core.Capability{"ALL"}},
						},
						ReadinessProbe: probe,
					}},
				},
			},
		},
	}
}

func readinessProbe(readiness runtime.KubernetesReadiness) *core.Probe {
	const portName = "http"
	probe := &core.Probe{PeriodSeconds: readiness.IntervalSeconds, TimeoutSeconds: readiness.TimeoutSeconds}
	if readiness.Path == "" {
		probe.TCPSocket = &core.TCPSocketAction{Port: intstr.FromString(portName)}
	} else {
		probe.HTTPGet = &core.HTTPGetAction{Path: readiness.Path, Port: intstr.FromString(portName)}
	}
	return probe
}

func containerPorts(action runtime.KubernetesRevisionSpec) []core.ContainerPort {
	var ports []core.ContainerPort
	for _, port := range action.Ports {
		ports = append(ports, core.ContainerPort{Name: port.Name, ContainerPort: int32(port.Port)})
	}
	if action.Port > 0 {
		ports = append(ports, core.ContainerPort{Name: "http", ContainerPort: int32(action.Port)})
	}
	return ports
}

func portsForDeployment(deployment *apps.Deployment) []core.ServicePort {
	if len(deployment.Spec.Template.Spec.Containers) != 1 {
		return nil
	}
	var ports []core.ServicePort
	for _, port := range deployment.Spec.Template.Spec.Containers[0].Ports {
		ports = append(ports, core.ServicePort{Name: port.Name, Port: port.ContainerPort, TargetPort: intstr.FromString(port.Name)})
	}
	return ports
}

func service(stamp meta.ObjectMeta, deployment *apps.Deployment, ports []core.ServicePort) *core.Service {
	return &core.Service{
		TypeMeta: meta.TypeMeta{APIVersion: "v1", Kind: "Service"}, ObjectMeta: stamp,
		Spec: core.ServiceSpec{Type: core.ServiceTypeClusterIP, Selector: deployment.Spec.Selector.MatchLabels, Ports: ports},
	}
}

func (e *Executor) applyRoute(ctx context.Context, action runtime.KubernetesRouteSpec) error {
	stamp := e.metadata(action.Ref)
	backend, exists, err := readOwned(ctx, e.kube.CoreV1().Services(e.config.Namespace), stamp)
	if err != nil {
		return err
	}
	if !exists || !allowedService(&backend.Spec) || backend.Annotations[initialBindingKey] != "" {
		return ErrBackend
	}
	if action.RevisionID != (runtime.ID{}) && (backend.Spec.Selector[revisionKey] != action.RevisionID.String() ||
		backend.Annotations[switchKey] != "" || backend.Annotations[failedSwitchKey] == action.RevisionID.String()) {
		return ErrStaleResource
	}
	if action.RevisionID != (runtime.ID{}) && e.sameRoute(ctx, stamp, backend, action) {
		return nil
	}
	if action.Port, err = servicePort(backend.Spec.Ports, action); err != nil {
		return err
	}
	if action.Profile == runtime.ProfileIngress {
		return applyRouteObject(ctx, e.kube.NetworkingV1().Ingresses(e.config.Namespace), e.ingress(stamp, action), stamp)
	}
	return applyRouteObject(ctx, e.gateway.HTTPRoutes(e.config.Namespace), e.httpRoute(stamp, action), stamp)
}

func servicePort(ports []core.ServicePort, action runtime.KubernetesRouteSpec) (uint16, error) {
	name := action.PortName
	if name == "" {
		name = "http"
	}
	for _, port := range ports {
		if port.Name == name && port.Port > 0 && port.Port <= 65535 {
			return uint16(port.Port), nil
		}
	}
	return 0, errcode.REQ006
}

func applyRouteObject[T object](ctx context.Context, client resourceClient[T], desired T, stamp meta.ObjectMeta) error {
	current, exists, err := readOwned(ctx, client, stamp)
	if err != nil {
		return err
	}
	return applyObject(ctx, client, desired, current, exists)
}

func (e *Executor) httpRoute(stamp meta.ObjectMeta, action runtime.KubernetesRouteSpec) *gateway.HTTPRoute {
	return &gateway.HTTPRoute{
		TypeMeta:   meta.TypeMeta{APIVersion: gateway.GroupVersion.String(), Kind: "HTTPRoute"},
		ObjectMeta: stamp,
		Spec: gateway.HTTPRouteSpec{
			CommonRouteSpec: gateway.CommonRouteSpec{ParentRefs: []gateway.ParentReference{{
				Name:        gateway.ObjectName(e.config.GatewayName),
				Namespace:   new(gateway.Namespace(e.config.GatewayNamespace)),
				SectionName: new(gateway.SectionName(e.config.Listener)),
			}}},
			Hostnames: []gateway.Hostname{gateway.Hostname(action.Hostname)},
			Rules: []gateway.HTTPRouteRule{{BackendRefs: []gateway.HTTPBackendRef{{
				BackendRef: gateway.BackendRef{BackendObjectReference: gateway.BackendObjectReference{
					Name: gateway.ObjectName(stamp.Name), Port: new(gateway.PortNumber(action.Port)),
				}},
			}}}},
		},
	}
}

func (e *Executor) ingress(stamp meta.ObjectMeta, action runtime.KubernetesRouteSpec) *networking.Ingress {
	host := string(action.Hostname)
	return &networking.Ingress{
		TypeMeta:   meta.TypeMeta{APIVersion: "networking.k8s.io/v1", Kind: "Ingress"},
		ObjectMeta: stamp,
		Spec: networking.IngressSpec{
			IngressClassName: new(e.config.Class),
			TLS:              []networking.IngressTLS{{Hosts: []string{host}, SecretName: e.config.TLSSecret}},
			Rules: []networking.IngressRule{{
				Host: host, IngressRuleValue: networking.IngressRuleValue{HTTP: &networking.HTTPIngressRuleValue{
					Paths: []networking.HTTPIngressPath{{
						Path: "/", PathType: new(networking.PathTypePrefix),
						Backend: networking.IngressBackend{Service: &networking.IngressServiceBackend{
							Name: stamp.Name, Port: networking.ServiceBackendPort{Number: int32(action.Port)},
						}},
					}},
				}},
			}},
		},
	}
}

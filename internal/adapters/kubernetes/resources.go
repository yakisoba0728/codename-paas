package kubernetes

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"

	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	networking "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	kuberuntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/client-go/util/csaupgrade"
	gateway "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/codename-dev/codename/internal/ports/runtime"
)

const (
	generationKey    = domain + "generation"
	fenceKey         = domain + "fence"
	revisionKey      = domain + "revision"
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

func ownership(current, desired meta.Object) error {
	for key, value := range desired.GetLabels() {
		if current.GetLabels()[key] != value {
			return ErrForeignResource
		}
	}
	for _, key := range []string{generationKey, fenceKey} {
		value, err := strconv.ParseUint(current.GetAnnotations()[key], 10, 64)
		if err != nil || value == 0 {
			return ErrForeignResource
		}
		requested, err := strconv.ParseUint(desired.GetAnnotations()[key], 10, 64)
		if err != nil || value > requested {
			return ErrStaleResource
		}
	}
	if current.GetDeletionTimestamp() != nil {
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
			return errors.New("Kubernetes admission changed the created resource ownership")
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

func (e *Executor) applyRevision(ctx context.Context, action runtime.KubernetesRevision) error {
	deployments := e.kube.AppsV1().Deployments(e.config.Namespace)
	services := e.kube.CoreV1().Services(e.config.Namespace)
	stamp := e.metadata(action.Ref)
	currentDeployment, hasDeployment, err := readOwned(ctx, deployments, stamp)
	if err != nil {
		return err
	}
	currentService, hasService, err := readOwned(ctx, services, stamp)
	if err != nil {
		return err
	}
	if err := applyObject(ctx, deployments, deployment(stamp, action), currentDeployment, hasDeployment); err != nil {
		return err
	}
	return applyObject(ctx, services, service(stamp, action.Port), currentService, hasService)
}

func deployment(stamp meta.ObjectMeta, action runtime.KubernetesRevision) *apps.Deployment {
	stamp.Annotations[revisionKey] = action.RevisionID.String()
	return &apps.Deployment{
		TypeMeta: meta.TypeMeta{APIVersion: "apps/v1", Kind: "Deployment"}, ObjectMeta: stamp,
		Spec: apps.DeploymentSpec{
			Replicas: new(action.Replicas),
			Selector: &meta.LabelSelector{MatchLabels: stamp.Labels},
			Template: core.PodTemplateSpec{
				ObjectMeta: meta.ObjectMeta{Labels: stamp.Labels},
				Spec: core.PodSpec{
					AutomountServiceAccountToken: new(false),
					EnableServiceLinks:           new(false),
					SecurityContext: &core.PodSecurityContext{
						RunAsNonRoot: new(true), RunAsUser: new(int64(10000)), RunAsGroup: new(int64(10000)),
						SeccompProfile: &core.SeccompProfile{Type: core.SeccompProfileTypeRuntimeDefault},
					},
					Containers: []core.Container{{
						Name: "app", Image: action.Repository + "@sha256:" + action.Digest.String(),
						Ports: []core.ContainerPort{{Name: "http", ContainerPort: int32(action.Port)}},
						SecurityContext: &core.SecurityContext{
							AllowPrivilegeEscalation: new(false), Capabilities: &core.Capabilities{Drop: []core.Capability{"ALL"}},
						},
						ReadinessProbe: &core.Probe{ProbeHandler: core.ProbeHandler{
							TCPSocket: &core.TCPSocketAction{Port: intstr.FromString("http")},
						}},
					}},
				},
			},
		},
	}
}

func service(stamp meta.ObjectMeta, port uint16) *core.Service {
	return &core.Service{
		TypeMeta: meta.TypeMeta{APIVersion: "v1", Kind: "Service"}, ObjectMeta: stamp,
		Spec: core.ServiceSpec{
			Type: core.ServiceTypeClusterIP, Selector: stamp.Labels,
			Ports: []core.ServicePort{{Name: "http", Port: int32(port), TargetPort: intstr.FromString("http")}},
		},
	}
}

func (e *Executor) applyRoute(ctx context.Context, action runtime.KubernetesRoute) error {
	stamp := e.metadata(action.Ref)
	backend, exists, err := readOwned(ctx, e.kube.CoreV1().Services(e.config.Namespace), stamp)
	if err != nil {
		return err
	}
	if !exists || !matchesStamp(backend, stamp) || len(backend.Spec.Ports) != 1 ||
		backend.Spec.Ports[0].Port != int32(action.Port) {
		return ErrBackend
	}
	if action.Profile == runtime.ProfileIngress {
		return applyRouteObject(ctx, e.kube.NetworkingV1().Ingresses(e.config.Namespace), e.ingress(stamp, action), stamp)
	}
	gw, err := e.gateway.Gateways(e.config.Namespace).Get(ctx, e.config.Gateway, meta.GetOptions{})
	if err != nil {
		return err
	}
	if !matchesListener(e.listener(gw), action.Hostname) {
		return runtime.ErrUnsupported
	}
	return applyRouteObject(ctx, e.gateway.HTTPRoutes(e.config.Namespace), e.httpRoute(stamp, action), stamp)
}

func applyRouteObject[T object](ctx context.Context, client resourceClient[T], desired T, stamp meta.ObjectMeta) error {
	current, exists, err := readOwned(ctx, client, stamp)
	if err != nil {
		return err
	}
	return applyObject(ctx, client, desired, current, exists)
}

func (e *Executor) httpRoute(stamp meta.ObjectMeta, action runtime.KubernetesRoute) *gateway.HTTPRoute {
	return &gateway.HTTPRoute{
		TypeMeta:   meta.TypeMeta{APIVersion: gateway.GroupVersion.String(), Kind: "HTTPRoute"},
		ObjectMeta: stamp,
		Spec: gateway.HTTPRouteSpec{
			CommonRouteSpec: gateway.CommonRouteSpec{ParentRefs: []gateway.ParentReference{{
				Name: gateway.ObjectName(e.config.Gateway), SectionName: new(gateway.SectionName(e.config.Listener)),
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

func (e *Executor) ingress(stamp meta.ObjectMeta, action runtime.KubernetesRoute) *networking.Ingress {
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

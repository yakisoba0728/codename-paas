package kubernetes

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/version"
	gateway "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

const gatewayAPI = "/apis/gateway.networking.k8s.io"

func (e *Executor) Capabilities(ctx context.Context, target runtime.TargetRef) (runtime.CapabilitySet, error) {
	capability, _, err := e.capabilities(ctx, target, true)
	return capability, err
}

// VerifyCluster reports whether the configured connector can deploy to the target.
func (e *Executor) VerifyCluster(ctx context.Context, target runtime.TargetRef) (runtime.CapabilitySet, error) {
	capability, err := e.Capabilities(ctx, target)
	if err != nil || len(capability.Diagnostics) == 0 {
		return capability, err
	}
	return capability, fmt.Errorf("%w: %w: %s", errcode.RUN002, runtime.ErrObservationOnly, capability.Diagnostics[0].Field)
}

func (e *Executor) capabilities(ctx context.Context, target runtime.TargetRef, verifyAdmission bool) (runtime.CapabilitySet, *gateway.Gateway, error) {
	if target.Kind != 0 && target.Kind != work.RuntimeKubernetes {
		return runtime.CapabilitySet{}, nil, errcode.RUN001
	}
	if target != e.config.Target {
		return runtime.CapabilitySet{}, nil, errcode.RES001
	}
	c := runtime.CapabilitySet{
		Runtime: work.RuntimeKubernetes, RoutingProfile: e.config.Profile,
		Controller: e.config.Controller, Class: e.config.Class,
	}
	raw, err := e.kube.Discovery().RESTClient().Get().AbsPath("/version").Do(ctx).Raw()
	if err != nil {
		return c, nil, err
	}
	var info version.Info
	if err := json.Unmarshal(raw, &info); err != nil {
		return c, nil, err
	}
	c.Version = info.GitVersion
	supported := supportedVersion(info.GitVersion)
	if !supported {
		unverified(&c, "kubernetes_version")
	}
	ns, err := e.kube.CoreV1().Namespaces().Get(ctx, e.config.Namespace, meta.GetOptions{})
	if err != nil || ns.Labels["pod-security.kubernetes.io/enforce"] != "restricted" {
		unverified(&c, "psa")
	}
	e.checkEvidence(ctx, &c)
	var gw *gateway.Gateway
	if e.config.Profile == runtime.ProfileGateway {
		if ns != nil && err == nil {
			gw = e.checkGateway(ctx, &c, labels.Set(ns.Labels))
		}
	} else {
		e.checkIngress(ctx, &c)
	}
	if verifyAdmission && supported && len(c.Diagnostics) == 0 {
		e.checkAdmission(ctx, &c)
		if len(c.Diagnostics) == 0 {
			c.KubernetesNodeLabels = e.schedulableNodeLabels(ctx)
		}
	}
	c.Restart = len(c.Diagnostics) == 0
	return c, gw, ctx.Err()
}

func (e *Executor) schedulableNodeLabels(ctx context.Context) []map[string]string {
	nodes, err := e.kube.CoreV1().Nodes().List(ctx, meta.ListOptions{})
	if err != nil {
		return nil
	}
	var result []map[string]string
	for _, node := range nodes.Items {
		ready := slices.ContainsFunc(node.Status.Conditions, func(condition core.NodeCondition) bool {
			return condition.Type == core.NodeReady && condition.Status == core.ConditionTrue
		})
		blocked := slices.ContainsFunc(node.Spec.Taints, func(taint core.Taint) bool {
			return taint.Effect == core.TaintEffectNoSchedule || taint.Effect == core.TaintEffectNoExecute
		})
		if ready && !blocked && !node.Spec.Unschedulable {
			result = append(result, node.Labels)
		}
	}
	return result
}

func unverified(c *runtime.CapabilitySet, field string) {
	c.Diagnostics = append(c.Diagnostics, runtime.Diagnostic{Code: "unverified", Field: field})
}

func (e *Executor) checkEvidence(ctx context.Context, c *runtime.CapabilitySet) {
	var evidence Evidence
	if e.config.Evidence != nil {
		evidence = e.config.Evidence(ctx, e.config.Target)
	}
	for _, check := range []struct {
		field string
		ok    bool
	}{
		{"evidence_expiry", evidence.ExpiresAt.After(time.Now())},
		{"network_policy", evidence.NetworkPolicyEnforced},
		{"secrets_encryption", evidence.SecretsEncrypted},
		{"restricted_rbac", evidence.RestrictedRBAC},
		{"cert_manager", evidence.CertificateReady},
		{"ingress_controller", e.config.Profile != runtime.ProfileIngress || evidence.IngressControllerReady},
	} {
		if !check.ok {
			unverified(c, check.field)
		}
	}
}

func (e *Executor) hasAPIs(ctx context.Context, path string, expected ...string) bool {
	var resources meta.APIResourceList
	if err := e.kube.Discovery().RESTClient().Get().AbsPath(path).Do(ctx).Into(&resources); err != nil {
		return false
	}
	for _, name := range expected {
		if !slices.ContainsFunc(resources.APIResources, func(resource meta.APIResource) bool { return resource.Name == name }) {
			return false
		}
	}
	return true
}

func (e *Executor) checkIngress(ctx context.Context, c *runtime.CapabilitySet) {
	err := e.kube.Discovery().RESTClient().Get().AbsPath(gatewayAPI).Do(ctx).Error()
	if !apierrors.IsNotFound(err) {
		unverified(c, "gateway_api_absence")
	}
	if !e.hasAPIs(ctx, "/apis/networking.k8s.io/v1", "ingresses", "ingressclasses") {
		unverified(c, "ingress_api")
		return
	}
	c.APIVersion = "v1"
	c.APIs = []string{"networking.k8s.io/v1"}
	class, err := e.kube.NetworkingV1().IngressClasses().Get(ctx, e.config.Class, meta.GetOptions{})
	if err != nil || class.Spec.Controller != e.config.Controller {
		unverified(c, "ingress_class")
	}
}

func (e *Executor) checkGateway(ctx context.Context, c *runtime.CapabilitySet, namespaceLabels labels.Set) *gateway.Gateway {
	if e.config.GatewayListener == "" || e.config.Listener != e.config.GatewayListener {
		unverified(c, "gateway_listener_plan")
		return nil
	}
	if !e.hasAPIs(ctx, gatewayAPI+"/v1", "gatewayclasses", "gateways", "httproutes") {
		unverified(c, "gateway_api")
		return nil
	}
	c.APIVersion = "v1"
	c.APIs = []string{"gateway.networking.k8s.io/v1"}
	class, err := e.gateway.GatewayClasses().Get(ctx, e.config.Class, meta.GetOptions{})
	if err != nil || string(class.Spec.ControllerName) != e.config.Controller ||
		!trueCondition(class.Status.Conditions, "Accepted", class.Generation) {
		unverified(c, "gateway_class")
	}
	gw, err := e.gateway.Gateways(e.config.GatewayNamespace).Get(ctx, e.config.GatewayName, meta.GetOptions{})
	switch {
	case apierrors.IsForbidden(err):
		unverified(c, "gateway_rbac")
		return nil
	case err != nil:
		unverified(c, "gateway_read")
		return nil
	case string(gw.Spec.GatewayClassName) != e.config.Class:
		unverified(c, "gateway_class")
		return nil
	case !trueCondition(gw.Status.Conditions, "Programmed", gw.Generation):
		unverified(c, "gateway_programmed")
		return nil
	}
	listener := e.listener(gw)
	if listener == nil {
		unverified(c, "gateway_listener")
		return nil
	}
	if e.config.Namespace == e.config.GatewayNamespace {
		unverified(c, "gateway_tls_namespace")
	}
	if listener.Hostname != nil {
		c.GatewayHostname = string(*listener.Hostname)
	}
	if !terminatesHTTPS(listener) {
		unverified(c, "gateway_listener_tls")
	} else if len(listener.TLS.CertificateRefs) != 1 || !localCertificate(listener.TLS.CertificateRefs[0], e.config) {
		unverified(c, "gateway_certificate")
	}
	sameNamespace := e.config.Namespace == e.config.GatewayNamespace
	allowed := listener.AllowedRoutes
	if allowed == nil {
		allowed = &gateway.AllowedRoutes{}
	}
	if !allowsHTTPRoute(allowed.Kinds) || !allowsNamespace(allowed.Namespaces, namespaceLabels, sameNamespace) {
		unverified(c, "gateway_allowed_routes")
	}
	checkListenerStatus(gw, e.config.Listener, c)
	return gw
}

func (e *Executor) listener(gw *gateway.Gateway) *gateway.Listener {
	for i := range gw.Spec.Listeners {
		if string(gw.Spec.Listeners[i].Name) == e.config.Listener {
			return &gw.Spec.Listeners[i]
		}
	}
	return nil
}

func terminatesHTTPS(listener *gateway.Listener) bool {
	return listener.Protocol == gateway.HTTPSProtocolType && listener.TLS != nil &&
		(listener.TLS.Mode == nil || *listener.TLS.Mode == gateway.TLSModeTerminate)
}

func localCertificate(ref gateway.SecretObjectReference, config Config) bool {
	return string(ref.Name) == config.TLSSecret &&
		(ref.Namespace == nil || string(*ref.Namespace) == config.GatewayNamespace) &&
		(ref.Group == nil || *ref.Group == "") && (ref.Kind == nil || *ref.Kind == "Secret")
}

func allowsHTTPRoute(kinds []gateway.RouteGroupKind) bool {
	return len(kinds) == 0 || slices.ContainsFunc(kinds, func(kind gateway.RouteGroupKind) bool {
		return kind.Kind == "HTTPRoute" && (kind.Group == nil || *kind.Group == gateway.GroupName)
	})
}

func allowsNamespace(namespaces *gateway.RouteNamespaces, namespaceLabels labels.Set, sameNamespace bool) bool {
	if namespaces == nil || namespaces.From == nil {
		return sameNamespace
	}
	switch *namespaces.From {
	case gateway.NamespacesFromSame:
		return sameNamespace
	case gateway.NamespacesFromAll:
		return true
	case gateway.NamespacesFromSelector:
		selector, err := meta.LabelSelectorAsSelector(namespaces.Selector)
		return err == nil && selector.Matches(namespaceLabels)
	case gateway.NamespacesFromNone:
		return false
	}
	return false
}

func checkListenerStatus(gw *gateway.Gateway, name string, c *runtime.CapabilitySet) {
	index := slices.IndexFunc(gw.Status.Listeners, func(status gateway.ListenerStatus) bool {
		return string(status.Name) == name
	})
	if index < 0 {
		unverified(c, "gateway_listener_status")
		return
	}
	conditions := gw.Status.Listeners[index].Conditions
	if !trueCondition(conditions, "Accepted", gw.Generation) || !trueCondition(conditions, "Programmed", gw.Generation) {
		unverified(c, "gateway_listener_status")
	}
	if !trueCondition(conditions, "ResolvedRefs", gw.Generation) {
		unverified(c, "gateway_resolved_refs")
	}
}

func trueCondition(conditions []meta.Condition, kind string, generation int64) bool {
	return slices.ContainsFunc(conditions, func(condition meta.Condition) bool {
		return condition.Type == kind && condition.Status == meta.ConditionTrue && condition.ObservedGeneration == generation
	})
}

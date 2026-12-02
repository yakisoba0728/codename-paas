package kubernetes

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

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
	if target != e.config.Target {
		return runtime.CapabilitySet{}, errcode.RUN002
	}
	c := runtime.CapabilitySet{
		Runtime: work.RuntimeKubernetes, RoutingProfile: e.config.Profile,
		Controller: e.config.Controller, Class: e.config.Class,
	}
	raw, err := e.kube.Discovery().RESTClient().Get().AbsPath("/version").Do(ctx).Raw()
	if err != nil {
		return c, err
	}
	var info version.Info
	if err := json.Unmarshal(raw, &info); err != nil {
		return c, err
	}
	c.Version = info.GitVersion
	ns, err := e.kube.CoreV1().Namespaces().Get(ctx, e.config.Namespace, meta.GetOptions{})
	if err != nil || ns.Labels["pod-security.kubernetes.io/enforce"] != "restricted" {
		unverified(&c, "psa")
	}
	e.checkEvidence(ctx, &c)
	if e.config.Profile == runtime.ProfileGateway {
		if ns != nil && err == nil {
			e.checkGateway(ctx, &c, labels.Set(ns.Labels))
		}
	} else {
		e.checkIngress(ctx, &c)
	}
	return c, ctx.Err()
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

func (e *Executor) checkGateway(ctx context.Context, c *runtime.CapabilitySet, namespaceLabels labels.Set) {
	if !e.hasAPIs(ctx, gatewayAPI+"/v1", "gatewayclasses", "gateways", "httproutes") {
		unverified(c, "gateway_api")
		return
	}
	c.APIVersion = "v1"
	c.APIs = []string{"gateway.networking.k8s.io/v1"}
	class, err := e.gateway.GatewayClasses().Get(ctx, e.config.Class, meta.GetOptions{})
	if err != nil || string(class.Spec.ControllerName) != e.config.Controller ||
		!trueCondition(class.Status.Conditions, "Accepted", class.Generation) {
		unverified(c, "gateway_class")
	}
	gw, err := e.gateway.Gateways(e.config.Namespace).Get(ctx, e.config.Gateway, meta.GetOptions{})
	if err != nil || string(gw.Spec.GatewayClassName) != e.config.Class ||
		!trueCondition(gw.Status.Conditions, "Programmed", gw.Generation) {
		unverified(c, "gateway")
		return
	}
	listener := e.listener(gw)
	if listener == nil || !e.listenerAllowed(listener, namespaceLabels) || !listenerReady(gw, e.config.Listener) {
		unverified(c, "gateway_listener")
	}
}

func (e *Executor) listener(gw *gateway.Gateway) *gateway.Listener {
	for i := range gw.Spec.Listeners {
		if string(gw.Spec.Listeners[i].Name) == e.config.Listener {
			return &gw.Spec.Listeners[i]
		}
	}
	return nil
}

func (e *Executor) listenerAllowed(listener *gateway.Listener, namespaceLabels labels.Set) bool {
	if listener.Protocol != gateway.HTTPSProtocolType || listener.TLS == nil ||
		len(listener.TLS.CertificateRefs) != 1 || !localCertificate(listener.TLS.CertificateRefs[0], e.config) {
		return false
	}
	allowed := listener.AllowedRoutes
	return allowed == nil || (allowsHTTPRoute(allowed.Kinds) && allowsNamespace(allowed.Namespaces, namespaceLabels))
}

func localCertificate(ref gateway.SecretObjectReference, config Config) bool {
	return string(ref.Name) == config.TLSSecret &&
		(ref.Namespace == nil || string(*ref.Namespace) == config.Namespace) &&
		(ref.Group == nil || *ref.Group == "") && (ref.Kind == nil || *ref.Kind == "Secret")
}

func allowsHTTPRoute(kinds []gateway.RouteGroupKind) bool {
	return len(kinds) == 0 || slices.ContainsFunc(kinds, func(kind gateway.RouteGroupKind) bool {
		return kind.Kind == "HTTPRoute" && (kind.Group == nil || *kind.Group == gateway.GroupName)
	})
}

func allowsNamespace(namespaces *gateway.RouteNamespaces, namespaceLabels labels.Set) bool {
	if namespaces == nil || namespaces.From == nil {
		return true
	}
	switch *namespaces.From {
	case gateway.NamespacesFromSame, gateway.NamespacesFromAll:
		return true
	case gateway.NamespacesFromSelector:
		selector, err := meta.LabelSelectorAsSelector(namespaces.Selector)
		return err == nil && selector.Matches(namespaceLabels)
	case gateway.NamespacesFromNone:
		return false
	}
	return false
}

func listenerReady(gw *gateway.Gateway, name string) bool {
	return slices.ContainsFunc(gw.Status.Listeners, func(status gateway.ListenerStatus) bool {
		return string(status.Name) == name &&
			trueCondition(status.Conditions, "Accepted", gw.Generation) &&
			trueCondition(status.Conditions, "Programmed", gw.Generation) &&
			trueCondition(status.Conditions, "ResolvedRefs", gw.Generation)
	})
}

func trueCondition(conditions []meta.Condition, kind string, generation int64) bool {
	return slices.ContainsFunc(conditions, func(condition meta.Condition) bool {
		return condition.Type == kind && condition.Status == meta.ConditionTrue && condition.ObservedGeneration == generation
	})
}

func matchesListener(listener *gateway.Listener, host runtime.ApprovedHostname) bool {
	if listener == nil {
		return false
	}
	if listener.Hostname == nil {
		return true
	}
	pattern := string(*listener.Hostname)
	if suffix, wildcard := strings.CutPrefix(pattern, "*"); wildcard {
		return strings.HasSuffix(string(host), suffix)
	}
	return pattern == string(host)
}

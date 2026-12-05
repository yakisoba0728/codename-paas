package kubernetes

import (
	"context"
	"maps"
	"slices"
	"strings"

	authorization "k8s.io/api/authorization/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/codename-dev/codename/internal/ports/runtime"
)

// grant is one verb on one resource, limited to one object when name is set.
type grant struct{ group, resource, verb, name string }

var readVerbs = []string{"get", "list", "watch"}

// The default discovery and ServiceAccount issuer roles grant these reads.
var discoveryURLs = []string{
	"/api", "/api/*", "/apis", "/apis/*", "/healthz", "/livez", "/openapi", "/openapi/*",
	"/readyz", "/version", "/version/", "/openid/v1/jwks", "/openid/v1/jwks/",
	"/.well-known/openid-configuration", "/.well-known/openid-configuration/",
}

// clusterReads are the unnamed grants that hold cluster-wide for the
// connector: node listing from its chart, and what every authenticated user holds.
var clusterReads = []grant{
	{"", "nodes", "list", ""},
	{"", "namespaces", "list", ""},
	{"", "namespaces", "watch", ""},
	{"authentication.k8s.io", "selfsubjectreviews", "create", ""},
	{"authorization.k8s.io", "selfsubjectaccessreviews", "create", ""},
	{"authorization.k8s.io", "selfsubjectrulesreviews", "create", ""},
	{"certificates.k8s.io", "clustertrustbundles", "get", ""},
	{"certificates.k8s.io", "clustertrustbundles", "list", ""},
	{"certificates.k8s.io", "clustertrustbundles", "watch", ""},
}

func (e *Executor) reviewNamespaceRules(ctx context.Context, namespaces map[string]types.UID) string {
	_, policies, ok := e.connectorPolicies(ctx)
	if !ok {
		return rbacIncomplete
	}
	names := slices.Sorted(maps.Keys(namespaces))
	cluster, local := e.chartReads(policies), map[grant]bool{}
	for _, namespace := range names {
		if issue := e.reviewNamespace(ctx, namespace, cluster, local); issue != "" {
			return issue
		}
	}
	for _, namespace := range append(names, "") {
		for _, verb := range readVerbs {
			if issue := e.denied(ctx, namespace, grant{"", "secrets", verb, ""}); issue != "" {
				return issue
			}
		}
	}
	return ""
}

// reviewNamespace checks the connector's rules in a namespace. A grant must be
// one of the cluster reads, or one the namespace allows that does not hold in
// every namespace. local remembers the grants found to hold in no other way.
func (e *Executor) reviewNamespace(ctx context.Context, namespace string, cluster []grant, local map[grant]bool) string {
	rules, issue := e.reviewRules(ctx, namespace)
	if issue != "" {
		return issue
	}
	if namespace == e.config.Namespace && slices.ContainsFunc(e.requiredGrants(), func(g grant) bool { return !slices.Contains(rules, g) }) {
		return rbacPermissions
	}
	for _, g := range rules {
		if slices.Contains(cluster, g) {
			continue
		}
		if !e.permitted(namespace, g) {
			return rbacPermissions
		}
		if !local[g] {
			if issue := e.denied(ctx, "", g); issue != "" {
				return issue
			}
			local[g] = true
		}
	}
	return ""
}

// chartReads are the cluster reads with the chart's named ones: its own
// namespace, its admission policies and bindings, and the approved class.
func (e *Executor) chartReads(policies [2]string) []grant {
	class := grant{"gateway.networking.k8s.io", "gatewayclasses", "get", e.config.Class}
	if e.config.Profile == runtime.ProfileIngress {
		class = grant{"networking.k8s.io", "ingressclasses", "get", e.config.Class}
	}
	reads := append(slices.Clone(clusterReads), grant{"", "namespaces", "get", e.config.Namespace}, class)
	for _, policy := range policies {
		reads = append(reads, grant{admissionGroup, "validatingadmissionpolicies", "get", policy},
			grant{admissionGroup, "validatingadmissionpolicybindings", "get", policy})
	}
	return reads
}

// reviewRules expands the connector's rules in a namespace, one grant per
// named object. A wildcard or an incomplete review cannot be bounded.
func (e *Executor) reviewRules(ctx context.Context, namespace string) ([]grant, string) {
	review, err := e.kube.AuthorizationV1().SelfSubjectRulesReviews().Create(ctx, &authorization.SelfSubjectRulesReview{
		Spec: authorization.SelfSubjectRulesReviewSpec{Namespace: namespace},
	}, meta.CreateOptions{})
	if err != nil || review.Status.Incomplete || review.Status.EvaluationError != "" {
		return nil, rbacIncomplete
	}
	for _, rule := range review.Status.NonResourceRules {
		if slices.ContainsFunc(rule.Verbs, func(verb string) bool { return verb != "get" }) ||
			slices.ContainsFunc(rule.NonResourceURLs, func(url string) bool { return !slices.Contains(discoveryURLs, url) }) {
			return nil, rbacPermissions
		}
	}
	var grants []grant
	for _, rule := range review.Status.ResourceRules {
		if slices.Contains(rule.APIGroups, "*") || slices.Contains(rule.Resources, "*") || slices.Contains(rule.Verbs, "*") ||
			slices.ContainsFunc(rule.Resources, func(resource string) bool { return strings.HasSuffix(resource, "/*") }) {
			return nil, rbacPermissions
		}
		grants = append(grants, ruleGrants(rule)...)
	}
	return grants, ""
}

func ruleGrants(rule authorization.ResourceRule) []grant {
	names := rule.ResourceNames
	if len(names) == 0 {
		names = []string{""}
	}
	var grants []grant
	for _, group := range rule.APIGroups {
		for _, resource := range rule.Resources {
			for _, verb := range rule.Verbs {
				for _, name := range names {
					grants = append(grants, grant{group, resource, verb, name})
				}
			}
		}
	}
	return grants
}

// requiredGrants are the grants the connector's namespace must hold for its
// profile: what the chart Role grants and the runtime uses. A Gateway
// connector lists the owned HTTPRoutes of a Service in a SHIFT and deletes a
// route resource's HTTPRoute (R-KR6), so a missing list or delete fails the
// cluster verification instead of the rollout.
func (e *Executor) requiredGrants() []grant {
	group, route, routeVerbs := "gateway.networking.k8s.io", "httproutes", []string{"get", "list", "create", "patch", "delete"}
	if e.config.Profile == runtime.ProfileIngress {
		group, route, routeVerbs = "networking.k8s.io", "ingresses", []string{"get", "create", "patch"}
	}
	resources := []struct {
		group, resource string
		verbs           []string
	}{
		{"apps", "deployments", []string{"get", "list", "create", "patch", "delete"}},
		{"", "services", []string{"get", "create", "update", "patch"}},
		{group, route, routeVerbs},
		{"", "pods", readVerbs},
		{"apps", "replicasets", readVerbs},
		{"discovery.k8s.io", "endpointslices", readVerbs},
	}
	var grants []grant
	for _, r := range resources {
		for _, verb := range r.verbs {
			grants = append(grants, grant{r.group, r.resource, verb, ""})
		}
	}
	return grants
}

func (e *Executor) permitted(namespace string, g grant) bool {
	if namespace != e.config.Namespace {
		return e.config.Profile == runtime.ProfileGateway && namespace == e.config.GatewayNamespace && e.approvedGatewayRead(g)
	}
	group, route := "gateway.networking.k8s.io", "httproutes"
	if e.config.Profile == runtime.ProfileIngress {
		group, route = "networking.k8s.io", "ingresses"
	}
	switch [2]string{g.group, g.resource} {
	case [2]string{"apps", "deployments"}:
		return slices.Contains([]string{"get", "list", "create", "patch", "delete"}, g.verb)
	case [2]string{"", "services"}:
		return slices.Contains([]string{"get", "create", "update", "patch"}, g.verb)
	case [2]string{group, route}:
		if e.config.Profile == runtime.ProfileGateway {
			// Route resources delete their HTTPRoute; a SHIFT lists the owned routes of a Service.
			return slices.Contains([]string{"get", "list", "create", "patch", "delete"}, g.verb)
		}
		return slices.Contains([]string{"get", "create", "patch"}, g.verb)
	case [2]string{"", "pods"}, [2]string{"apps", "replicasets"}, [2]string{"discovery.k8s.io", "endpointslices"}:
		return slices.Contains(readVerbs, g.verb)
	}
	return false
}

// approvedGatewayRead reports whether a grant reads the approved Gateway by
// name, the only grant the Gateway namespace may hold.
func (e *Executor) approvedGatewayRead(g grant) bool {
	return slices.Contains([]grant{
		{"gateway.networking.k8s.io", "gateways", "get", e.config.GatewayName},
		{"gateway.networking.k8s.io", "gateways", "watch", e.config.GatewayName},
	}, g)
}

// denied reports whether the authorizer refuses a grant in a namespace, or in
// every namespace when it is empty.
func (e *Executor) denied(ctx context.Context, namespace string, g grant) string {
	resource, subresource, _ := strings.Cut(g.resource, "/")
	review, err := e.kube.AuthorizationV1().SelfSubjectAccessReviews().Create(ctx, &authorization.SelfSubjectAccessReview{
		Spec: authorization.SelfSubjectAccessReviewSpec{ResourceAttributes: &authorization.ResourceAttributes{
			Namespace: namespace, Group: g.group, Resource: resource, Subresource: subresource, Verb: g.verb, Name: g.name,
		}},
	}, meta.CreateOptions{})
	if err != nil || review.Status.EvaluationError != "" {
		return rbacIncomplete
	}
	if review.Status.Allowed {
		return rbacPermissions
	}
	return ""
}

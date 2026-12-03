package kubernetes

import (
	"context"
	"maps"
	"slices"
	"strings"

	authorization "k8s.io/api/authorization/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/codename-dev/codename/internal/ports/runtime"
)

// grant is one verb on one resource, limited to one object when name is set.
type grant struct{ group, resource, verb, name string }

var readVerbs = []string{"get", "list", "watch"}

// clusterReads are the unnamed grants that hold cluster-wide for the
// connector: node listing from its chart, and what every authenticated user holds.
var clusterReads = []grant{
	{"", "nodes", "list", ""},
	{"authentication.k8s.io", "selfsubjectreviews", "create", ""},
	{"authorization.k8s.io", "selfsubjectaccessreviews", "create", ""},
	{"authorization.k8s.io", "selfsubjectrulesreviews", "create", ""},
	{"certificates.k8s.io", "clustertrustbundles", "get", ""},
	{"certificates.k8s.io", "clustertrustbundles", "list", ""},
	{"certificates.k8s.io", "clustertrustbundles", "watch", ""},
}

// systemNamespaces exist in every cluster, where the chart grants nothing.
// The connector cannot list namespaces, so these are the others it reviews.
var systemNamespaces = []string{"default", "kube-system", "kube-public", "kube-node-lease"}

// restrictedRBAC reports whether the connector's ServiceAccount reads no
// Secret, writes only its workloads in the environment namespace, reads only
// the approved Gateway in the Gateway namespace, holds nothing in the system
// namespaces, and holds cluster-wide only its chart's reads, named as the
// chart names them. A grant in a namespace the connector cannot name is
// outside what it can review.
func (e *Executor) restrictedRBAC(ctx context.Context) bool {
	_, policies, ok := e.connectorPolicies(ctx)
	if !ok {
		return false
	}
	scopes := map[string]func(grant) bool{e.config.Namespace: e.permitted}
	if e.config.Profile == runtime.ProfileGateway && e.config.GatewayNamespace != e.config.Namespace {
		scopes[e.config.GatewayNamespace] = e.approvedGatewayRead
	}
	for _, namespace := range systemNamespaces {
		if _, named := scopes[namespace]; !named {
			scopes[namespace] = func(grant) bool { return false }
		}
	}
	cluster, local := e.chartReads(policies), map[grant]bool{}
	for namespace, allowed := range scopes {
		if !e.restrictedIn(ctx, namespace, allowed, cluster, local) {
			return false
		}
	}
	for _, namespace := range append(slices.Collect(maps.Keys(scopes)), "") {
		for _, verb := range readVerbs {
			if !e.denied(ctx, namespace, grant{"", "secrets", verb, ""}) {
				return false
			}
		}
	}
	return true
}

// restrictedIn reviews the connector's rules in a namespace. A grant must be
// one of the cluster reads, or one the namespace allows that does not hold in
// every namespace. local remembers the grants found to hold in no other way.
func (e *Executor) restrictedIn(ctx context.Context, namespace string, allowed func(grant) bool, cluster []grant, local map[grant]bool) bool {
	rules, ok := e.reviewRules(ctx, namespace)
	if !ok {
		return false
	}
	for _, g := range rules {
		if slices.Contains(cluster, g) {
			continue
		}
		if !allowed(g) || !local[g] && !e.denied(ctx, "", g) {
			return false
		}
		local[g] = true
	}
	return true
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
func (e *Executor) reviewRules(ctx context.Context, namespace string) ([]grant, bool) {
	review, err := e.kube.AuthorizationV1().SelfSubjectRulesReviews().Create(ctx, &authorization.SelfSubjectRulesReview{
		Spec: authorization.SelfSubjectRulesReviewSpec{Namespace: namespace},
	}, meta.CreateOptions{})
	if err != nil || review.Status.Incomplete || review.Status.EvaluationError != "" {
		return nil, false
	}
	for _, rule := range review.Status.NonResourceRules {
		if slices.ContainsFunc(rule.Verbs, func(verb string) bool { return verb != "get" }) {
			return nil, false
		}
	}
	var grants []grant
	for _, rule := range review.Status.ResourceRules {
		if slices.Contains(rule.APIGroups, "*") || slices.Contains(rule.Resources, "*") || slices.Contains(rule.Verbs, "*") ||
			slices.ContainsFunc(rule.Resources, func(resource string) bool { return strings.HasSuffix(resource, "/*") }) {
			return nil, false
		}
		grants = append(grants, ruleGrants(rule)...)
	}
	return grants, true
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

// permitted reports whether the environment namespace may hold a grant: a
// read of anything but Secrets, or a write of the connector's workloads.
func (e *Executor) permitted(g grant) bool {
	switch {
	case g.resource == "secrets":
		return false
	case slices.Contains(readVerbs, g.verb):
		return true
	}
	route := grant{"gateway.networking.k8s.io", "httproutes", "", ""}
	if e.config.Profile == runtime.ProfileIngress {
		route = grant{"networking.k8s.io", "ingresses", "", ""}
	}
	workload := slices.Contains([]grant{{"apps", "deployments", "", ""}, {"", "services", "", ""}, route}, grant{g.group, g.resource, "", ""})
	return workload && slices.Contains([]string{"create", "update", "patch", "delete", "deletecollection"}, g.verb)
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
func (e *Executor) denied(ctx context.Context, namespace string, g grant) bool {
	resource, subresource, _ := strings.Cut(g.resource, "/")
	review, err := e.kube.AuthorizationV1().SelfSubjectAccessReviews().Create(ctx, &authorization.SelfSubjectAccessReview{
		Spec: authorization.SelfSubjectAccessReviewSpec{ResourceAttributes: &authorization.ResourceAttributes{
			Namespace: namespace, Group: g.group, Resource: resource, Subresource: subresource, Verb: g.verb, Name: g.name,
		}},
	}, meta.CreateOptions{})
	return err == nil && !review.Status.Allowed && review.Status.EvaluationError == ""
}

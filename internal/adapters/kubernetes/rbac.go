package kubernetes

import (
	"context"
	"slices"
	"strings"

	authorization "k8s.io/api/authorization/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/codename-dev/codename/internal/ports/runtime"
)

type grant struct{ group, resource, verb string }

var readVerbs = []string{"get", "list", "watch"}

// clusterReads are the grants that hold cluster-wide for the connector: node
// listing from its chart, and what every authenticated user holds.
var clusterReads = []grant{
	{"", "nodes", "list"},
	{"authentication.k8s.io", "selfsubjectreviews", "create"},
	{"authorization.k8s.io", "selfsubjectaccessreviews", "create"},
	{"authorization.k8s.io", "selfsubjectrulesreviews", "create"},
	{"certificates.k8s.io", "clustertrustbundles", "get"},
	{"certificates.k8s.io", "clustertrustbundles", "list"},
	{"certificates.k8s.io", "clustertrustbundles", "watch"},
}

// restrictedRBAC reports whether the connector's ServiceAccount reads no
// Secret, writes only its workloads in the environment namespace, and holds no
// grant in every namespace or on a cluster resource beyond its chart. A grant
// in a namespace the connector cannot name is outside what it can review.
func (e *Executor) restrictedRBAC(ctx context.Context) bool {
	namespaces := []string{e.config.Namespace}
	if e.config.Profile == runtime.ProfileGateway && e.config.GatewayNamespace != e.config.Namespace {
		namespaces = append(namespaces, e.config.GatewayNamespace)
	}
	reviewed := map[grant]bool{}
	for _, namespace := range namespaces {
		if !e.restrictedIn(ctx, namespace, reviewed) {
			return false
		}
	}
	for _, namespace := range append(namespaces, "") {
		for _, verb := range readVerbs {
			if !e.denied(ctx, namespace, grant{"", "secrets", verb}) {
				return false
			}
		}
	}
	return true
}

// restrictedIn reviews the connector's rules in a namespace. A namespaced
// grant must not hold in every namespace, and a grant on any other cluster
// resource must not hold without a resource name.
func (e *Executor) restrictedIn(ctx context.Context, namespace string, reviewed map[grant]bool) bool {
	rules, ok := e.reviewRules(ctx, namespace)
	if !ok {
		return false
	}
	for _, g := range rules {
		if !e.permitted(namespace, g) {
			return false
		}
		if slices.Contains(clusterReads, g) || reviewed[g] {
			continue
		}
		if !e.denied(ctx, "", g) {
			return false
		}
		reviewed[g] = true
	}
	return true
}

// reviewRules expands the connector's rules in a namespace. A wildcard or an
// incomplete review cannot be bounded.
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
		for _, group := range rule.APIGroups {
			for _, resource := range rule.Resources {
				for _, verb := range rule.Verbs {
					grants = append(grants, grant{group, resource, verb})
				}
			}
		}
	}
	return grants, true
}

func (e *Executor) permitted(namespace string, g grant) bool {
	switch {
	case g.resource == "secrets":
		return false
	case slices.Contains(readVerbs, g.verb), slices.Contains(clusterReads, g):
		return true
	}
	route := grant{"gateway.networking.k8s.io", "httproutes", ""}
	if e.config.Profile == runtime.ProfileIngress {
		route = grant{"networking.k8s.io", "ingresses", ""}
	}
	workload := slices.Contains([]grant{{"apps", "deployments", ""}, {"", "services", ""}, route}, grant{g.group, g.resource, ""})
	return namespace == e.config.Namespace && workload &&
		slices.Contains([]string{"create", "update", "patch", "delete", "deletecollection"}, g.verb)
}

func (e *Executor) denied(ctx context.Context, namespace string, g grant) bool {
	resource, subresource, _ := strings.Cut(g.resource, "/")
	review, err := e.kube.AuthorizationV1().SelfSubjectAccessReviews().Create(ctx, &authorization.SelfSubjectAccessReview{
		Spec: authorization.SelfSubjectAccessReviewSpec{ResourceAttributes: &authorization.ResourceAttributes{
			Namespace: namespace, Group: g.group, Resource: resource, Subresource: subresource, Verb: g.verb,
		}},
	}, meta.CreateOptions{})
	return err == nil && !review.Status.Allowed && review.Status.EvaluationError == ""
}

package kubernetes

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	admission "k8s.io/api/admissionregistration/v1"
	authentication "k8s.io/api/authentication/v1"
	authorization "k8s.io/api/authorization/v1"
	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/apimachinery/pkg/util/version"

	"github.com/codename-dev/codename/internal/ports/runtime"
)

const (
	admissionGroup = "admissionregistration.k8s.io"
	namespaceLabel = "kubernetes.io/metadata.name"
	admissionAPI   = "/apis/" + admissionGroup + "/v1"
)

// The v1 admission API became GA with Kubernetes 1.30.
func supportedVersion(gitVersion string) bool {
	parsed, err := version.ParseSemantic(gitVersion)
	return err == nil && parsed.AtLeast(version.MustParseSemantic("1.30.0"))
}

func (e *Executor) checkAdmission(ctx context.Context, c *runtime.CapabilitySet) {
	if !e.hasAPIs(ctx, admissionAPI, "validatingadmissionpolicies", "validatingadmissionpolicybindings") {
		unverified(c, "admission_api")
		return
	}
	names, ok := e.checkPolicies(ctx)
	switch {
	case !ok:
		unverified(c, "admission_policy")
	case !e.admissionPermissionsRestricted(ctx):
		unverified(c, "admission_permissions")
	case !e.checkAdmissionDryRuns(ctx, names):
		unverified(c, "admission_dry_run")
	}
}

// connectorPolicies names the chart's admission policies after the
// ServiceAccount the connector runs as, and returns that user.
func (e *Executor) connectorPolicies(ctx context.Context) (string, [2]string, bool) {
	prefix := "system:serviceaccount:" + e.config.Namespace + ":"
	review, err := e.kube.AuthenticationV1().SelfSubjectReviews().Create(ctx, &authentication.SelfSubjectReview{}, meta.CreateOptions{})
	if err != nil {
		return "", [2]string{}, false
	}
	username := review.Status.UserInfo.Username
	account, ok := strings.CutPrefix(username, prefix)
	if !ok || len(validation.IsDNS1123Subdomain(account)) != 0 || account == e.config.WorkloadServiceAccount {
		return "", [2]string{}, false
	}
	stem := e.config.Namespace + "-" + account
	return username, [2]string{stem + "-workload", stem + "-service"}, true
}

func (e *Executor) checkPolicies(ctx context.Context) ([2]string, bool) {
	username, names, ok := e.connectorPolicies(ctx)
	if !ok {
		return names, false
	}
	policies := e.kube.AdmissionregistrationV1()
	for i, rule := range []struct{ group, resource string }{{"apps", "deployments"}, {"", "services"}} {
		policy, err := policies.ValidatingAdmissionPolicies().Get(ctx, names[i], meta.GetOptions{})
		if err != nil || !policyMatches(policy.Spec, username, rule.group, rule.resource) {
			return names, false
		}
		binding, err := policies.ValidatingAdmissionPolicyBindings().Get(ctx, names[i], meta.GetOptions{})
		if err != nil || !bindingMatches(binding.Spec, names[i], e.config.Namespace) {
			return names, false
		}
	}
	return names, true
}

func policyMatches(spec admission.ValidatingAdmissionPolicySpec, username, group, resource string) bool {
	scope := spec.MatchConstraints
	if spec.FailurePolicy == nil || *spec.FailurePolicy != admission.Fail || spec.ParamKind != nil ||
		len(spec.Validations) == 0 || len(spec.MatchConditions) != 1 ||
		spec.MatchConditions[0].Expression != fmt.Sprintf("request.userInfo.username == %q", username) ||
		scope == nil || len(scope.ResourceRules) != 1 || len(scope.ExcludeResourceRules) != 0 ||
		!emptySelector(scope.NamespaceSelector) || !emptySelector(scope.ObjectSelector) {
		return false
	}
	rule := scope.ResourceRules[0]
	return len(rule.ResourceNames) == 0 && slices.Equal(rule.APIGroups, []string{group}) &&
		slices.Equal(rule.APIVersions, []string{"v1"}) && slices.Equal(rule.Resources, []string{resource}) &&
		len(rule.Operations) == 2 && slices.Contains(rule.Operations, admission.Create) && slices.Contains(rule.Operations, admission.Update) &&
		(rule.Scope == nil || *rule.Scope == admission.AllScopes || *rule.Scope == admission.NamespacedScope)
}

func bindingMatches(spec admission.ValidatingAdmissionPolicyBindingSpec, name, namespace string) bool {
	scope := spec.MatchResources
	return spec.PolicyName == name && spec.ParamRef == nil && slices.Equal(spec.ValidationActions, []admission.ValidationAction{admission.Deny}) &&
		scope != nil && scope.NamespaceSelector != nil && len(scope.ResourceRules) == 0 && len(scope.ExcludeResourceRules) == 0 &&
		len(scope.NamespaceSelector.MatchExpressions) == 0 && maps.Equal(scope.NamespaceSelector.MatchLabels, map[string]string{namespaceLabel: namespace}) &&
		emptySelector(scope.ObjectSelector)
}

func emptySelector(selector *meta.LabelSelector) bool {
	return selector == nil || len(selector.MatchLabels) == 0 && len(selector.MatchExpressions) == 0
}

func (e *Executor) admissionPermissionsRestricted(ctx context.Context) bool {
	auth := e.kube.AuthorizationV1()
	resources := []struct{ group, name string }{
		{admissionGroup, "validatingadmissionpolicies"},
		{admissionGroup, "validatingadmissionpolicybindings"},
		{"", "namespaces"},
	}
	mutations := []string{"create", "update", "patch", "delete", "deletecollection"}

	// A review without a resource name cannot discover permissions granted for
	// individual names. Check enumerated rules as well, and reject incomplete results.
	rules, err := auth.SelfSubjectRulesReviews().Create(ctx, &authorization.SelfSubjectRulesReview{
		Spec: authorization.SelfSubjectRulesReviewSpec{Namespace: e.config.Namespace},
	}, meta.CreateOptions{})
	if err != nil || rules.Status.Incomplete || rules.Status.EvaluationError != "" {
		return false
	}
	for _, resource := range resources {
		for _, rule := range rules.Status.ResourceRules {
			if includes(rule.APIGroups, resource.group) && slices.ContainsFunc(rule.Resources, func(name string) bool {
				return name == "*" || name == resource.name || strings.HasPrefix(name, resource.name+"/")
			}) &&
				slices.ContainsFunc(mutations, func(verb string) bool { return includes(rule.Verbs, verb) }) {
				return false
			}
		}
		for _, verb := range mutations {
			review, err := auth.SelfSubjectAccessReviews().Create(ctx, &authorization.SelfSubjectAccessReview{
				Spec: authorization.SelfSubjectAccessReviewSpec{ResourceAttributes: &authorization.ResourceAttributes{
					Group: resource.group, Version: "v1", Resource: resource.name, Verb: verb,
				}},
			}, meta.CreateOptions{})
			if err != nil || review.Status.Allowed || review.Status.EvaluationError != "" {
				return false
			}
		}
	}
	return true
}

func includes(values []string, value string) bool {
	return slices.Contains(values, "*") || slices.Contains(values, value)
}

func (e *Executor) checkAdmissionDryRuns(ctx context.Context, names [2]string) bool {
	dryRun := meta.CreateOptions{DryRun: []string{meta.DryRunAll}}
	deployments := e.kube.AppsV1().Deployments(e.config.Namespace)
	deployment := e.deployment(e.metadata(runtime.ResourceRef{ID: runtime.ID{1}}), runtime.KubernetesRevisionSpec{
		Ref: runtime.ResourceRef{ID: runtime.ID{1}}, RevisionID: runtime.ID{1}, Replicas: 1,
		Repository: "example.invalid/codename/admission-check",
	})
	deployment.Name, deployment.GenerateName = "", "codename-admission-"
	services := e.kube.CoreV1().Services(e.config.Namespace)
	service := &core.Service{
		ObjectMeta: meta.ObjectMeta{Namespace: e.config.Namespace, GenerateName: "codename-admission-"},
		Spec: core.ServiceSpec{
			Type: core.ServiceTypeClusterIP, Selector: map[string]string{"app": "codename-admission"},
			Ports: []core.ServicePort{{Name: "http", Port: 8080}},
		},
	}
	if _, err := deployments.Create(ctx, deployment, dryRun); err != nil {
		return false
	}
	if _, err := services.Create(ctx, service, dryRun); err != nil {
		return false
	}
	deployment.Spec.Template.Spec.ServiceAccountName = "codename-admission-fixture"
	_, err := deployments.Create(ctx, deployment, dryRun)
	if !deniedByPolicy(err, names[0]) {
		return false
	}
	service.Spec.ExternalIPs = []string{"192.0.2.1"}
	_, err = services.Create(ctx, service, dryRun)
	return deniedByPolicy(err, names[1])
}

func deniedByPolicy(err error, name string) bool {
	return apierrors.IsForbidden(err) && strings.Contains(err.Error(), fmt.Sprintf(
		"ValidatingAdmissionPolicy '%s' with binding '%s' denied request:", name, name))
}

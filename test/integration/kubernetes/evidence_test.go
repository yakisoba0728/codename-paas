//go:build integration

package kubernetes_test

import (
	"context"
	"os"
	"slices"
	"testing"
	"time"

	authorization "k8s.io/api/authorization/v1"
	rbac "k8s.io/api/rbac/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"

	adapter "github.com/codename-dev/codename/internal/adapters/kubernetes"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

// TestConnectorProvesEvidenceOnK3s runs the connector's own evidence round
// with the chart's ServiceAccount. The chart's RBAC and the shared cert-manager
// prove; a Secret read, a cluster read beyond the chart or a Gateway read
// beyond the approved name does not. The test is not parallel: its temporary
// grants end before the parallel tests that check the connector's boundaries
// resume.
func TestConnectorProvesEvidenceOnK3s(t *testing.T) {
	fixture := openConnector(t)
	config := runtimeConfig(t, fixture.admin, fixture.namespace)
	config.Evidence = nil
	prove := func() []string {
		t.Helper()
		executor, err := adapter.New(fixture.restricted, config)
		check(t, err)
		executor.ProveEvidence(t.Context())
		defer func() { _ = executor.Close() }()
		caps, err := executor.Capabilities(t.Context(), config.Target)
		check(t, err)
		var fields []string
		for _, diagnostic := range caps.Diagnostics {
			fields = append(fields, diagnostic.Field)
		}
		return fields
	}
	if unproved := prove(); slices.ContainsFunc([]string{"evidence_expiry", "restricted_rbac", "cert_manager"},
		func(field string) bool { return slices.Contains(unproved, field) }) {
		t.Fatalf("the chart's connector did not prove its RBAC and cert-manager: %v", unproved)
	}

	namespace, admin := fixture.namespace, fixture.admin
	name := namespace + "-evidence-grant"
	subject := []rbac.Subject{{Kind: rbac.ServiceAccountKind, Name: os.Getenv("R3B_CONNECTOR"), Namespace: namespace}}
	for _, grant := range []struct {
		name    string
		profile string
		rule    rbac.PolicyRule
		check   authorization.ResourceAttributes
	}{
		{
			name:  "a Secret read in the environment",
			rule:  rbac.PolicyRule{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}},
			check: authorization.ResourceAttributes{Namespace: namespace, Resource: "secrets", Verb: "get"},
		},
		{
			name:  "a cluster read beyond the chart",
			rule:  rbac.PolicyRule{APIGroups: []string{"scheduling.k8s.io"}, Resources: []string{"priorityclasses"}, Verbs: []string{"list"}},
			check: authorization.ResourceAttributes{Group: "scheduling.k8s.io", Resource: "priorityclasses", Verb: "list"},
		},
		{
			name:  "a named cluster read beyond the chart",
			rule:  rbac.PolicyRule{APIGroups: []string{""}, Resources: []string{"namespaces"}, ResourceNames: []string{"kube-system"}, Verbs: []string{"get"}},
			check: authorization.ResourceAttributes{Resource: "namespaces", Verb: "get", Name: "kube-system"},
		},
		{
			name: "a read of every Gateway in the Gateway namespace", profile: runtime.ProfileGateway,
			rule: rbac.PolicyRule{APIGroups: []string{"gateway.networking.k8s.io"}, Resources: []string{"gateways"}, Verbs: []string{"get"}},
			check: authorization.ResourceAttributes{Namespace: config.GatewayNamespace, Group: "gateway.networking.k8s.io",
				Resource: "gateways", Verb: "get"},
		},
	} {
		if grant.profile != "" && grant.profile != config.Profile {
			continue
		}
		roles, bindings := admin.RbacV1().Roles(grant.check.Namespace), admin.RbacV1().RoleBindings(grant.check.Namespace)
		clusterRoles, clusterBindings := admin.RbacV1().ClusterRoles(), admin.RbacV1().ClusterRoleBindings()
		cluster := grant.check.Namespace == ""
		ctx := t.Context()
		if cluster {
			_, err := clusterRoles.Create(ctx, &rbac.ClusterRole{ObjectMeta: meta.ObjectMeta{Name: name}, Rules: []rbac.PolicyRule{grant.rule}}, meta.CreateOptions{})
			check(t, err)
			_, err = clusterBindings.Create(ctx, &rbac.ClusterRoleBinding{ObjectMeta: meta.ObjectMeta{Name: name}, Subjects: subject,
				RoleRef: rbac.RoleRef{APIGroup: rbac.GroupName, Kind: "ClusterRole", Name: name}}, meta.CreateOptions{})
			check(t, err)
		} else {
			_, err := roles.Create(ctx, &rbac.Role{ObjectMeta: meta.ObjectMeta{Name: name}, Rules: []rbac.PolicyRule{grant.rule}}, meta.CreateOptions{})
			check(t, err)
			_, err = bindings.Create(ctx, &rbac.RoleBinding{ObjectMeta: meta.ObjectMeta{Name: name}, Subjects: subject,
				RoleRef: rbac.RoleRef{APIGroup: rbac.GroupName, Kind: "Role", Name: name}}, meta.CreateOptions{})
			check(t, err)
		}
		revoke := func() {
			ctx := context.WithoutCancel(t.Context())
			if cluster {
				_ = clusterBindings.Delete(ctx, name, meta.DeleteOptions{})
				_ = clusterRoles.Delete(ctx, name, meta.DeleteOptions{})
			} else {
				_ = bindings.Delete(ctx, name, meta.DeleteOptions{})
				_ = roles.Delete(ctx, name, meta.DeleteOptions{})
			}
		}
		t.Cleanup(revoke)
		awaitAccess(t, fixture, grant.check, true)
		if unproved := prove(); !slices.Contains(unproved, "restricted_rbac") {
			t.Errorf("%s was proved restricted: %v", grant.name, unproved)
		}
		revoke()
		awaitAccess(t, fixture, grant.check, false)
	}
}

// awaitAccess waits until the authorizer serves the grant the test changed.
func awaitAccess(t *testing.T, fixture connectorFixture, attributes authorization.ResourceAttributes, allowed bool) {
	t.Helper()
	err := wait.PollUntilContextTimeout(t.Context(), 100*time.Millisecond, 30*time.Second, true, func(ctx context.Context) (bool, error) {
		review, err := fixture.connector.AuthorizationV1().SelfSubjectAccessReviews().Create(ctx,
			&authorization.SelfSubjectAccessReview{Spec: authorization.SelfSubjectAccessReviewSpec{ResourceAttributes: &attributes}}, meta.CreateOptions{})
		return err == nil && review.Status.Allowed == allowed, nil
	})
	check(t, err)
}

//go:build integration

package kubernetes_test

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"testing"
	"time"

	authorization "k8s.io/api/authorization/v1"
	core "k8s.io/api/core/v1"
	rbac "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"

	adapter "github.com/codename-dev/codename/internal/adapters/kubernetes"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

const networkProbeImage = "docker.io/library/busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"

// TestConnectorProvesEvidenceOnK3s runs the connector's own evidence round
// with the chart's ServiceAccount. The chart's RBAC, its probe NetworkPolicy
// and the shared cert-manager prove; a Secret read, a cluster read beyond the
// chart or a Gateway read beyond the approved name does not, nor does the
// probe without the chart's policy. An operator's encryption attestation
// proves only where the k3s servers publish the hash it names. The test is
// not parallel: its temporary grants and policy change end before the
// parallel tests that check the connector's boundaries resume.
func TestConnectorProvesEvidenceOnK3s(t *testing.T) {
	fixture := openConnector(t)
	config := runtimeConfig(t, fixture.admin, fixture.namespace)
	config.Evidence = nil
	probing := config
	probing.NetworkProbeImage = networkProbeImage
	prove := func(config adapter.Config) []string {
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
	if unproved := prove(probing); slices.ContainsFunc([]string{"evidence_expiry", "restricted_rbac", "cert_manager", "network_policy"},
		func(field string) bool { return slices.Contains(unproved, field) }) {
		t.Fatalf("the chart's connector did not prove its RBAC, NetworkPolicy and cert-manager: %v", unproved)
	}
	assertProbesRemoved(t, fixture)
	withoutProbePolicy(t, fixture, func() {
		var seen probeObservation
		stop := watchProbes(t, fixture, &seen)
		unproved := prove(probing)
		stop()
		if !seen.serverReady || !seen.clientRunning || seen.clientReady || !slices.Contains(unproved, "network_policy") {
			t.Errorf("without the chart's policy the probe observed %+v and left %v unproved", seen, unproved)
		}
	})
	assertProbesRemoved(t, fixture)
	checkEncryptionAttestation(t, fixture, config.Target.TargetID, func() []string { return prove(config) })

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
		if unproved := prove(config); !slices.Contains(unproved, "restricted_rbac") {
			t.Errorf("%s was proved restricted: %v", grant.name, unproved)
		}
		revoke()
		awaitAccess(t, fixture, grant.check, false)
	}
}

// checkEncryptionAttestation annotates the environment namespace as the
// operator does. The attestation proves Secret encryption on the encrypted
// disposable k3s, whose server publishes its configuration hash, and never on
// a host k3s without encryption. Another hash or an expired attestation proves
// nothing anywhere.
func checkEncryptionAttestation(t *testing.T, fixture connectorFixture, target work.ID, prove func() []string) {
	t.Helper()
	servers, err := fixture.admin.CoreV1().Nodes().List(t.Context(), meta.ListOptions{LabelSelector: "node-role.kubernetes.io/control-plane"})
	check(t, err)
	published := ""
	for _, server := range servers.Items {
		published = server.Annotations["k3s.io/encryption-config-hash"]
	}
	encrypted := os.Getenv("R3B_ENCRYPTION_VERIFIED") == "1"
	if encrypted == (published == "") {
		t.Fatalf("encryption verified: %t, but the k3s server publishes the hash %q", encrypted, published)
	}
	annotate := func(value any) {
		patch, err := json.Marshal(map[string]any{"metadata": map[string]any{"annotations": map[string]any{
			"codename.example/secrets-encryption": value}}})
		check(t, err)
		_, err = fixture.admin.CoreV1().Namespaces().Patch(context.WithoutCancel(t.Context()), fixture.namespace, types.MergePatchType,
			patch, meta.PatchOptions{})
		check(t, err)
	}
	t.Cleanup(func() { annotate(nil) })
	attestation := func(observed time.Time, hash string) string {
		raw, err := json.Marshal(map[string]any{"target": target.String(), "observedAt": observed, "encryptionConfig": hash,
			"result": "encrypted"})
		check(t, err)
		return string(raw)
	}
	attested := published
	if attested == "" {
		attested = "start-unpublished"
	}
	now := time.Now()
	annotate(attestation(now, attested))
	if unproved := prove(); slices.Contains(unproved, "secrets_encryption") == encrypted {
		t.Errorf("an attestation of %q where the server publishes %q left %v unproved", attested, published, unproved)
	}
	for name, value := range map[string]string{
		"another configuration":  attestation(now, "reencrypt_finished-other"),
		"an expired attestation": attestation(now.Add(-30*24*time.Hour), attested),
	} {
		annotate(value)
		if unproved := prove(); !slices.Contains(unproved, "secrets_encryption") {
			t.Errorf("%s proved Secret encryption", name)
		}
	}
}

// withoutProbePolicy runs check with the chart's probe NetworkPolicy removed
// and restores it afterwards.
func withoutProbePolicy(t *testing.T, fixture connectorFixture, check func()) {
	t.Helper()
	policies := fixture.admin.NetworkingV1().NetworkPolicies(fixture.namespace)
	policy, err := policies.Get(t.Context(), os.Getenv("R3B_CONNECTOR")+"-network-probe", meta.GetOptions{})
	if err != nil {
		t.Fatalf("the connector chart has no probe NetworkPolicy: %v", err)
	}
	restored := policy.DeepCopy()
	restored.ObjectMeta = meta.ObjectMeta{Name: policy.Name, Namespace: policy.Namespace, Labels: policy.Labels, Annotations: policy.Annotations}
	restore := func() {
		_, err := policies.Create(context.WithoutCancel(t.Context()), restored, meta.CreateOptions{})
		if err != nil && !apierrors.IsAlreadyExists(err) {
			t.Errorf("restoring the probe NetworkPolicy: %v", err)
		}
	}
	t.Cleanup(restore)
	if err := policies.Delete(t.Context(), policy.Name, meta.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	check()
	restore()
}

// probeObservation records how far the connector's probe got: its server
// listened, its client ran, and whether the client ever proved the policy.
type probeObservation struct{ serverReady, clientRunning, clientReady bool }

func (seen *probeObservation) record(pods []core.Pod) {
	for _, pod := range pods {
		ready := slices.ContainsFunc(pod.Status.Conditions, func(c core.PodCondition) bool {
			return c.Type == core.PodReady && c.Status == core.ConditionTrue
		})
		switch pod.Labels["codename.example/network-probe"] {
		case "server":
			seen.serverReady = seen.serverReady || ready
		case "client":
			seen.clientReady = seen.clientReady || ready
			seen.clientRunning = seen.clientRunning || slices.ContainsFunc(pod.Status.ContainerStatuses,
				func(c core.ContainerStatus) bool { return c.State.Running != nil })
		}
	}
}

// watchProbes records the probe Pods until the returned stop is called.
func watchProbes(t *testing.T, fixture connectorFixture, seen *probeObservation) func() {
	t.Helper()
	done, watched := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(watched)
		for {
			pods, err := fixture.admin.CoreV1().Pods(fixture.namespace).List(context.WithoutCancel(t.Context()),
				meta.ListOptions{LabelSelector: "codename.example/network-probe"})
			if err == nil {
				seen.record(pods.Items)
			}
			select {
			case <-done:
				return
			case <-time.After(500 * time.Millisecond):
			}
		}
	}()
	return func() {
		close(done)
		<-watched
	}
}

// assertProbesRemoved checks that the connector removed its probe Deployments
// and waits until their Pods are gone.
func assertProbesRemoved(t *testing.T, fixture connectorFixture) {
	t.Helper()
	probes := meta.ListOptions{LabelSelector: "codename.example/network-probe"}
	deployments, err := fixture.admin.AppsV1().Deployments(fixture.namespace).List(t.Context(), probes)
	check(t, err)
	if len(deployments.Items) != 0 {
		t.Fatalf("the connector left %d probe Deployments", len(deployments.Items))
	}
	err = wait.PollUntilContextTimeout(t.Context(), 500*time.Millisecond, time.Minute, true, func(ctx context.Context) (bool, error) {
		pods, err := fixture.admin.CoreV1().Pods(fixture.namespace).List(ctx, probes)
		return err == nil && len(pods.Items) == 0, nil
	})
	check(t, err)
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

package kubernetes

import (
	"slices"
	"strings"
	"testing"
	"time"

	authentication "k8s.io/api/authentication/v1"
	authorization "k8s.io/api/authorization/v1"
	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	kuberuntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/codename-dev/codename/internal/ports/runtime"
)

type reviewKey struct{ namespace, group, resource, verb, name string }

// rbacCluster answers the connector's self reviews from its user, the rules it
// holds in each namespace and the access reviews an authorizer allows.
type rbacCluster struct {
	user            string
	rules           map[string][]authorization.ResourceRule
	nonResource     []authorization.NonResourceRule
	incomplete      string
	evaluationError string
	allowed         map[reviewKey]bool
}

func rule(group, resource string, verbs ...string) authorization.ResourceRule {
	return authorization.ResourceRule{APIGroups: []string{group}, Resources: []string{resource}, Verbs: verbs}
}

func named(r authorization.ResourceRule, names ...string) authorization.ResourceRule {
	r.ResourceNames = names
	return r
}

// chartRBAC is what the connector chart and the default bindings of an
// authenticated user grant in the environment and Gateway namespaces.
func chartRBAC(profile string) *rbacCluster {
	cluster := []authorization.ResourceRule{
		rule("", "nodes", "list"),
		rule("", "namespaces", "list", "watch"),
		named(rule("", "namespaces", "get"), "fixture"),
		{APIGroups: []string{admissionGroup}, Resources: []string{"validatingadmissionpolicies", "validatingadmissionpolicybindings"},
			ResourceNames: []string{workloadPolicy, servicePolicy}, Verbs: []string{"get"}},
		rule("authentication.k8s.io", "selfsubjectreviews", "create"),
		{APIGroups: []string{"authorization.k8s.io"}, Resources: []string{"selfsubjectaccessreviews", "selfsubjectrulesreviews"}, Verbs: []string{"create"}},
		rule("certificates.k8s.io", "clustertrustbundles", "get", "list", "watch"),
	}
	class, route := rule("gateway.networking.k8s.io", "gatewayclasses", "get"), rule("gateway.networking.k8s.io", "httproutes", "get", "list", "create", "patch", "delete")
	if profile == runtime.ProfileIngress {
		class, route = rule("networking.k8s.io", "ingressclasses", "get"), rule("networking.k8s.io", "ingresses", "get", "create", "patch")
	}
	cluster = append(cluster, named(class, "fixture"))
	environment := append(slices.Clone(cluster),
		rule("apps", "deployments", "get", "list", "create", "patch", "delete"),
		rule("discovery.k8s.io", "endpointslices", "get", "list", "watch"),
		rule("", "pods", "get", "list", "watch"),
		rule("apps", "replicasets", "get", "list", "watch"),
		rule("", "pods", "list"),
		rule("", "services", "get", "create", "update", "patch"),
		route,
	)
	gateway := named(rule("gateway.networking.k8s.io", "gateways", "get", "watch"), "fixture")
	rules := map[string][]authorization.ResourceRule{"fixture": environment, "operator": slices.Clone(cluster)}
	if profile == runtime.ProfileGateway {
		rules["operator"] = append(rules["operator"], gateway)
	}
	for _, namespace := range []string{"default", "kube-system", "kube-public", "kube-node-lease", "third"} {
		rules[namespace] = cluster
	}
	return &rbacCluster{
		user:  "system:serviceaccount:fixture:connector",
		rules: rules,
		nonResource: []authorization.NonResourceRule{{Verbs: []string{"get"}, NonResourceURLs: []string{
			"/api", "/apis/*", "/version", "/.well-known/openid-configuration/", "/openid/v1/jwks/",
		}}},
		allowed: map[reviewKey]bool{},
	}
}

func (c *rbacCluster) executor(profile string) *Executor {
	client := fake.NewClientset()
	client.PrependReactor("create", "selfsubjectrulesreviews", func(action k8stesting.Action) (bool, kuberuntime.Object, error) {
		review := action.(k8stesting.CreateAction).GetObject().(*authorization.SelfSubjectRulesReview).DeepCopy()
		namespace := review.Spec.Namespace
		review.Status = authorization.SubjectRulesReviewStatus{
			ResourceRules: c.rules[namespace], NonResourceRules: c.nonResource, Incomplete: namespace == c.incomplete,
		}
		if namespace == c.evaluationError {
			review.Status.EvaluationError = "fixture"
		}
		return true, review, nil
	})
	client.PrependReactor("create", "selfsubjectaccessreviews", func(action k8stesting.Action) (bool, kuberuntime.Object, error) {
		review := action.(k8stesting.CreateAction).GetObject().(*authorization.SelfSubjectAccessReview).DeepCopy()
		attributes := review.Spec.ResourceAttributes
		resource := attributes.Resource
		if attributes.Subresource != "" {
			resource += "/" + attributes.Subresource
		}
		review.Status.Allowed = c.allowed[reviewKey{attributes.Namespace, attributes.Group, resource, attributes.Verb, attributes.Name}]
		return true, review, nil
	})
	client.PrependReactor("create", "selfsubjectreviews", func(action k8stesting.Action) (bool, kuberuntime.Object, error) {
		review := action.(k8stesting.CreateAction).GetObject().(*authentication.SelfSubjectReview).DeepCopy()
		review.Status.UserInfo.Username = c.user
		return true, review, nil
	})
	config := fixtureConfig(profile)
	config.GatewayName = config.Gateway
	return &Executor{config: config, kube: client}
}

// The connector proves restricted RBAC from its own reviews: no Secret read,
// workload writes only in its namespace, and no grant that holds in every
// namespace or on a cluster resource beyond its chart.
func TestConnectorReviewsItsOwnRBAC(t *testing.T) {
	snapshot := func(cluster *rbacCluster) map[string]types.UID {
		uids := make(map[string]types.UID, len(cluster.rules))
		for namespace := range cluster.rules {
			uids[namespace] = types.UID(namespace)
		}
		return uids
	}
	for _, profile := range []string{runtime.ProfileGateway, runtime.ProfileIngress} {
		cluster := chartRBAC(profile)
		if issue := cluster.executor(profile).reviewNamespaceRules(t.Context(), snapshot(cluster)); issue != "" {
			t.Fatalf("the %s chart grants are not restricted: %s", profile, issue)
		}
	}
	extra := func(namespace string, added authorization.ResourceRule) func(*rbacCluster) {
		return func(c *rbacCluster) { c.rules[namespace] = append(c.rules[namespace], added) }
	}
	without := func(namespace string, removed authorization.ResourceRule) func(*rbacCluster) {
		return func(c *rbacCluster) {
			c.rules[namespace] = slices.DeleteFunc(slices.Clone(c.rules[namespace]), func(r authorization.ResourceRule) bool {
				return slices.Equal(r.APIGroups, removed.APIGroups) && slices.Equal(r.Resources, removed.Resources)
			})
		}
	}
	// withRule replaces the namespace's rules for a resource with a narrower one.
	withRule := func(namespace string, narrowed authorization.ResourceRule) func(*rbacCluster) {
		return func(c *rbacCluster) {
			without(namespace, narrowed)(c)
			c.rules[namespace] = append(c.rules[namespace], narrowed)
		}
	}
	allow := func(key reviewKey) func(*rbacCluster) {
		return func(c *rbacCluster) { c.allowed[key] = true }
	}
	for _, tc := range []struct {
		name    string
		profile string
		change  func(*rbacCluster)
	}{
		{"a Secret read in the environment", runtime.ProfileGateway, extra("fixture", rule("", "secrets", "get"))},
		{"a Secret read an authorizer allows in every namespace", runtime.ProfileGateway, allow(reviewKey{"", "", "secrets", "list", ""})},
		{"a Secret read in the Gateway namespace", runtime.ProfileGateway, allow(reviewKey{"operator", "", "secrets", "watch", ""})},
		{"Pods created around the workload policy", runtime.ProfileGateway, extra("fixture", rule("", "pods", "create"))},
		{"a scale subresource write", runtime.ProfileGateway, extra("fixture", rule("apps", "deployments/scale", "patch"))},
		{"a wildcard verb", runtime.ProfileGateway, extra("fixture", rule("apps", "deployments", "*"))},
		{"a wildcard subresource", runtime.ProfileGateway, extra("fixture", rule("", "pods/*", "get"))},
		{"impersonation", runtime.ProfileGateway, extra("fixture", rule("", "serviceaccounts", "impersonate"))},
		{"a workload write in the Gateway namespace", runtime.ProfileGateway, extra("operator", rule("", "services", "create"))},
		{"a workload write in every namespace", runtime.ProfileGateway, allow(reviewKey{"", "apps", "deployments", "create", ""})},
		{"a read of every namespace", runtime.ProfileGateway, allow(reviewKey{"", "", "pods", "list", ""})},
		{"a cluster resource read beyond the chart", runtime.ProfileGateway, func(c *rbacCluster) {
			extra("fixture", rule("rbac.authorization.k8s.io", "clusterroles", "get"))(c)
			allow(reviewKey{"", "rbac.authorization.k8s.io", "clusterroles", "get", ""})(c)
		}},
		{"an incomplete review", runtime.ProfileGateway, func(c *rbacCluster) { c.incomplete = "operator" }},
		{"a failed review in a third namespace", runtime.ProfileGateway, func(c *rbacCluster) { c.evaluationError = "third" }},
		{"a named workload write in a third namespace", runtime.ProfileGateway,
			extra("third", named(rule("apps", "deployments", "patch"), "application"))},
		{"a named sensitive read in a third namespace", runtime.ProfileGateway,
			extra("third", named(rule("", "secrets", "get"), "application"))},
		{"a non-resource write", runtime.ProfileGateway, func(c *rbacCluster) {
			c.nonResource = append(c.nonResource, authorization.NonResourceRule{Verbs: []string{"post"}, NonResourceURLs: []string{"/logs"}})
		}},
		{"a non-resource read outside discovery", runtime.ProfileGateway, func(c *rbacCluster) {
			c.nonResource = append(c.nonResource, authorization.NonResourceRule{Verbs: []string{"get"}, NonResourceURLs: []string{"/metrics"}})
		}},
		{"a route write of the other profile", runtime.ProfileIngress, extra("fixture", rule("gateway.networking.k8s.io", "httproutes", "create"))},
		{"a read of every Gateway in the Gateway namespace", runtime.ProfileGateway,
			extra("operator", rule("gateway.networking.k8s.io", "gateways", "get", "watch"))},
		{"a read of another Gateway", runtime.ProfileGateway,
			extra("operator", named(rule("gateway.networking.k8s.io", "gateways", "get"), "fixture", "other"))},
		{"another read in the Gateway namespace", runtime.ProfileGateway, extra("operator", rule("", "configmaps", "get"))},
		{"a write of the approved Gateway", runtime.ProfileGateway,
			extra("operator", named(rule("gateway.networking.k8s.io", "gateways", "patch"), "fixture"))},
		{"a grant in a system namespace", runtime.ProfileIngress, extra("kube-system", rule("", "configmaps", "get"))},
		{"a Secret read an authorizer allows in a system namespace", runtime.ProfileGateway,
			allow(reviewKey{"default", "", "secrets", "get", ""})},
		{"a named cluster read beyond the chart", runtime.ProfileGateway, func(c *rbacCluster) {
			extra("fixture", named(rule("rbac.authorization.k8s.io", "clusterroles", "get"), "admin"))(c)
			allow(reviewKey{"", "rbac.authorization.k8s.io", "clusterroles", "get", "admin"})(c)
		}},
		{"a read of another namespace by name", runtime.ProfileGateway, func(c *rbacCluster) {
			extra("fixture", named(rule("", "namespaces", "get"), "kube-system"))(c)
			allow(reviewKey{"", "", "namespaces", "get", "kube-system"})(c)
		}},
		{"a read of another admission policy", runtime.ProfileIngress, func(c *rbacCluster) {
			extra("fixture", named(rule(admissionGroup, "validatingadmissionpolicies", "get"), "other"))(c)
			allow(reviewKey{"", admissionGroup, "validatingadmissionpolicies", "get", "other"})(c)
		}},
		{"a read of another class", runtime.ProfileIngress, func(c *rbacCluster) {
			extra("fixture", named(rule("networking.k8s.io", "ingressclasses", "get"), "other"))(c)
			allow(reviewKey{"", "networking.k8s.io", "ingressclasses", "get", "other"})(c)
		}},
		// M5: a connector that cannot list or delete its routes cannot hand
		// over or remove them, so its grants do not pass as the chart's.
		{"route writes without list and delete", runtime.ProfileGateway,
			withRule("fixture", rule("gateway.networking.k8s.io", "httproutes", "get", "create", "patch"))},
		{"route writes without delete", runtime.ProfileGateway,
			withRule("fixture", rule("gateway.networking.k8s.io", "httproutes", "get", "list", "create", "patch"))},
		{"Ingress writes without patch", runtime.ProfileIngress,
			withRule("fixture", rule("networking.k8s.io", "ingresses", "get", "create"))},
		{"workload writes without delete", runtime.ProfileIngress,
			withRule("fixture", rule("apps", "deployments", "get", "list", "create", "patch"))},
		{"no rollout reads", runtime.ProfileGateway, without("fixture", rule("apps", "replicasets", "get", "list", "watch"))},
		{"a connector outside the environment namespace", runtime.ProfileGateway, func(c *rbacCluster) {
			c.user = "system:serviceaccount:operator:connector"
		}},
	} {
		cluster := chartRBAC(tc.profile)
		tc.change(cluster)
		if cluster.executor(tc.profile).reviewNamespaceRules(t.Context(), snapshot(cluster)) == "" {
			t.Errorf("%s passed as restricted RBAC", tc.name)
		}
	}
}

// The connector retries an unproved round after a minute, doubling up to the
// refresh interval, and refreshes complete evidence before it expires, however
// long its round took.
func TestConnectorEvidenceSchedule(t *testing.T) {
	complete := Evidence{ExpiresAt: time.Now().Add(evidenceLifetime), NetworkPolicyEnforced: true, SecretsEncrypted: true,
		RestrictedRBAC: true, CertificateReady: true}
	if evidenceRefresh >= evidenceLifetime || evidenceRound+networkProbeCleanup >= evidenceLifetime-evidenceRefresh {
		t.Fatal("the evidence can expire before the next round proves it again")
	}
	for elapsed, want := range map[time.Duration]time.Duration{
		0: evidenceRefresh, evidenceRound: evidenceRefresh - evidenceRound, evidenceRefresh + time.Second: 0,
	} {
		if wait, failures := nextProof(complete, runtime.ProfileGateway, 3, elapsed); wait != want || failures != 0 {
			t.Fatalf("complete evidence from a round that began %v ago waits %v with %d failures", elapsed, wait, failures)
		}
	}
	unproved := complete
	unproved.RestrictedRBAC = false
	failures := 0
	var waits []time.Duration
	for range 6 {
		var wait time.Duration
		wait, failures = nextProof(unproved, runtime.ProfileGateway, failures, evidenceRound)
		waits = append(waits, wait)
	}
	if !slices.Equal(waits, []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, evidenceRefresh, evidenceRefresh}) {
		t.Fatalf("retries after unproved rounds = %v", waits)
	}
	for name, evidence := range map[string]Evidence{
		"expired":                    {NetworkPolicyEnforced: true, SecretsEncrypted: true, RestrictedRBAC: true, CertificateReady: true},
		"an unready Ingress profile": complete,
	} {
		profile := runtime.ProfileGateway
		if strings.Contains(name, "Ingress") {
			profile = runtime.ProfileIngress
		}
		if wait, _ := nextProof(evidence, profile, 0, 0); wait != evidenceRetry {
			t.Errorf("%s evidence waits %v", name, wait)
		}
	}
}

// A connector without supplied evidence proves what it can before it serves,
// keeps the rest unproved, and stops proving on Close.
func TestConnectorProvesItsOwnEvidence(t *testing.T) {
	executor, api := fixtureExecutor(t, runtime.ProfileGateway)
	executor.config.Evidence = nil
	api.put("/apis/cert-manager.io/v1", `{"apiVersion":"v1","kind":"APIResourceList","groupVersion":"cert-manager.io/v1",
		"resources":[{"name":"certificates"},{"name":"issuers"},{"name":"clusterissuers"}]}`)
	if caps, err := executor.Capabilities(t.Context(), executor.config.Target); err != nil || !hasField(caps, "evidence_expiry") {
		t.Fatalf("a connector that proved nothing has evidence: %+v, %v", caps, err)
	}
	executor.ProveEvidence(t.Context())
	t.Cleanup(func() { _ = executor.Close() })
	caps, err := executor.Capabilities(t.Context(), executor.config.Target)
	var fields []string
	for _, diagnostic := range caps.Diagnostics {
		fields = append(fields, diagnostic.Field)
	}
	if err != nil || !slices.Equal(fields, []string{"network_policy", "secrets_encryption"}) {
		t.Fatalf("proved evidence leaves %v, %v", fields, err)
	}

	permit := func(allowed bool) { api.mu.Lock(); defer api.mu.Unlock(); api.permissions = allowed }
	permit(true)
	if executor.proveEvidence(t.Context(), t.Context()).RestrictedRBAC {
		t.Fatal("RBAC that allows a Secret read was proved restricted")
	}
	permit(false)
	api.put("/apis/cert-manager.io/v1", `{"apiVersion":"v1","kind":"APIResourceList","groupVersion":"cert-manager.io/v1",
		"resources":[{"name":"certificates"},{"name":"issuers"}]}`)
	if executor.proveEvidence(t.Context(), t.Context()).CertificateReady {
		t.Fatal("cert-manager without cluster issuers was proved ready")
	}
	api.putObject(t, nsPath, &core.Namespace{TypeMeta: meta.TypeMeta{APIVersion: "v1", Kind: "Namespace"}, ObjectMeta: meta.ObjectMeta{
		Name: "fixture", Labels: map[string]string{"pod-security.kubernetes.io/enforce": "restricted", "test": "true"},
		Annotations: map[string]string{encryptionAttestationKey: attest(t, time.Now(), nil)},
	}})
	api.putObject(t, "/api/v1/nodes", &core.NodeList{TypeMeta: meta.TypeMeta{APIVersion: "v1", Kind: "NodeList"},
		Items: []core.Node{*encryptionNode("server", true, fixtureEncryptionHash)}})
	if !executor.proveEvidence(t.Context(), t.Context()).SecretsEncrypted {
		t.Fatal("an attested encryption configuration was not proved")
	}

	closed := make(chan struct{})
	go func() {
		_ = executor.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not stop proving the evidence")
	}
}

func hasField(caps runtime.CapabilitySet, field string) bool {
	return slices.ContainsFunc(caps.Diagnostics, func(d runtime.Diagnostic) bool { return d.Field == field })
}

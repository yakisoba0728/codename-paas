package kubernetes

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	kuberuntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

const fixtureEncryptionHash = "start-ec9cacf49a0ab88fe5a0f2aba3e1cbfb7280654495b1e5794075ecbf9846e7c6"

// encryptionCluster runs the connector against an environment namespace with
// the given attestation and the given nodes.
func encryptionCluster(t *testing.T, attestation string, nodes ...*core.Node) (*fake.Clientset, *Executor) {
	t.Helper()
	namespace := &core.Namespace{ObjectMeta: meta.ObjectMeta{Name: "fixture"}}
	if attestation != "" {
		namespace.Annotations = map[string]string{encryptionAttestationKey: attestation}
	}
	objects := []kuberuntime.Object{namespace}
	for _, node := range nodes {
		objects = append(objects, node)
	}
	client := fake.NewClientset(objects...)
	return client, &Executor{config: fixtureConfig(runtime.ProfileGateway), kube: client}
}

func encryptionNode(name string, server bool, hash string) *core.Node {
	node := &core.Node{ObjectMeta: meta.ObjectMeta{Name: name, Labels: map[string]string{}, Annotations: map[string]string{}}}
	if server {
		node.Labels[controlPlaneRole] = "true"
	}
	if hash != "" {
		node.Annotations[encryptionConfigHash] = hash
	}
	return node
}

// attest encodes an attestation the operator verified at the given time,
// with the given fields replaced.
func attest(t *testing.T, observed time.Time, replace map[string]any) string {
	t.Helper()
	fields := map[string]any{"target": work.ID{1}.String(), "observedAt": observed, "encryptionConfig": fixtureEncryptionHash,
		"result": "encrypted"}
	for key, value := range replace {
		if value == nil {
			delete(fields, key)
		} else {
			fields[key] = value
		}
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// The operator's attestation proves Secret encryption only for this target,
// within its 30 days for the whole evidence lifetime, and while every k3s
// server still publishes the configuration hash it names.
func TestConnectorProvesSecretsEncryption(t *testing.T) {
	now := time.Now()
	expires := now.Add(evidenceLifetime)
	server, worker := encryptionNode("server", true, fixtureEncryptionHash), encryptionNode("worker", false, "")
	lasting := now.Add(evidenceLifetime - encryptionAttestationLifetime)
	for name, observed := range map[string]time.Time{
		"a current attestation":                          now.Add(-time.Hour),
		"an attestation from a clock slightly ahead":     now.Add(encryptionAttestationSkew / 2),
		"an attestation lasting as long as the evidence": lasting,
	} {
		if _, executor := encryptionCluster(t, attest(t, observed, nil), server, worker); !executor.secretsEncrypted(t.Context(), now, expires) {
			t.Errorf("%s was not proved", name)
		}
	}
	if _, executor := encryptionCluster(t, attest(t, now, nil)+" \n\t", server); !executor.secretsEncrypted(t.Context(), now, expires) {
		t.Error("whitespace after a complete attestation was rejected")
	}
	// The fake lists nodes by name, so a stale server follows the attested one
	// in one case and precedes it in the other.
	for name, cluster := range map[string]struct {
		attestation string
		nodes       []*core.Node
	}{
		"no attestation":            {"", []*core.Node{server}},
		"malformed attestation":     {`{"target":`, []*core.Node{server}},
		"an unknown field":          {attest(t, now, map[string]any{"verifiedBy": "operator"}), []*core.Node{server}},
		"two attestations":          {attest(t, now, nil) + attest(t, now, nil), []*core.Node{server}},
		"an extra object delimiter": {attest(t, now, nil) + "}", []*core.Node{server}},
		"an extra array delimiter":  {attest(t, now, nil) + "]", []*core.Node{server}},
		"another target":            {attest(t, now, map[string]any{"target": work.ID{9}.String()}), []*core.Node{server}},
		"no target":                 {attest(t, now, map[string]any{"target": nil}), []*core.Node{server}},
		"an unencrypted result":     {attest(t, now, map[string]any{"result": "identity"}), []*core.Node{server}},
		"no configuration hash":     {attest(t, now, map[string]any{"encryptionConfig": ""}), []*core.Node{encryptionNode("server", true, "")}},
		"a future observation":      {attest(t, now.Add(2*encryptionAttestationSkew), nil), []*core.Node{server}},
		"an expired attestation":    {attest(t, now.Add(-encryptionAttestationLifetime), nil), []*core.Node{server}},
		"expiring before evidence":  {attest(t, lasting.Add(-time.Second), nil), []*core.Node{server}},
		"another configuration":     {attest(t, now, nil), []*core.Node{encryptionNode("server", true, "start-other")}},
		"one server rotated":        {attest(t, now, nil), []*core.Node{server, encryptionNode("server-2", true, "reencrypt_finished-other")}},
		"a server without the hash": {attest(t, now, nil), []*core.Node{server, encryptionNode("second", true, "")}},
		"no k3s server":             {attest(t, now, nil), []*core.Node{worker}},
	} {
		if _, executor := encryptionCluster(t, cluster.attestation, cluster.nodes...); executor.secretsEncrypted(t.Context(), now, expires) {
			t.Errorf("%s proved Secret encryption", name)
		}
	}
	for _, resource := range []string{"namespaces", "nodes"} {
		client, executor := encryptionCluster(t, attest(t, now, nil), server)
		client.PrependReactor("*", resource, func(k8stesting.Action) (bool, kuberuntime.Object, error) {
			return true, nil, errors.New("forbidden")
		})
		if executor.secretsEncrypted(t.Context(), now, expires) {
			t.Errorf("an unreadable %s proved Secret encryption", resource)
		}
	}
}

package kubernetes

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"time"

	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// The operator attests Secret encryption at rest with an annotation on the
// environment namespace, which the connector reads but cannot change.
const (
	encryptionAttestationKey      = domain + "secrets-encryption"
	encryptionAttestationLifetime = 30 * 24 * time.Hour
	encryptionAttestationSkew     = time.Minute
	encryptionConfigHash          = "k3s.io/encryption-config-hash"
	controlPlaneRole              = "node-role.kubernetes.io/control-plane"
)

// encryptionAttestation names the connector's target, when the operator
// verified Secret encryption at rest, the k3s encryption configuration hash
// the verification saw, and its result.
type encryptionAttestation struct {
	Target           string    `json:"target"`
	ObservedAt       time.Time `json:"observedAt"`
	EncryptionConfig string    `json:"encryptionConfig"`
	Result           string    `json:"result"`
}

// secretsEncrypted proves Secret encryption at rest until the evidence
// expires. The attestation must name this connector's target and report
// Secrets encrypted, its 30 days must outlast the evidence, and every k3s
// server must still publish the encryption configuration hash it names.
// A hash change invalidates the proof. Disabling encryption without changing
// the published hash can remain undetected until the attestation expires.
func (e *Executor) secretsEncrypted(ctx context.Context, now, expires time.Time) bool {
	namespace, err := e.kube.CoreV1().Namespaces().Get(ctx, e.config.Namespace, meta.GetOptions{})
	if err != nil {
		return false
	}
	var attested encryptionAttestation
	decoder := json.NewDecoder(strings.NewReader(namespace.Annotations[encryptionAttestationKey]))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&attested) != nil || decoder.Decode(new(json.RawMessage)) != io.EOF || attested.Target != e.config.Target.TargetID.String() ||
		attested.Result != "encrypted" || attested.EncryptionConfig == "" || attested.ObservedAt.After(now.Add(encryptionAttestationSkew)) ||
		attested.ObservedAt.Add(encryptionAttestationLifetime).Before(expires) {
		return false
	}
	servers, err := e.kube.CoreV1().Nodes().List(ctx, meta.ListOptions{LabelSelector: controlPlaneRole})
	if err != nil || len(servers.Items) == 0 {
		return false
	}
	for _, server := range servers.Items {
		if server.Annotations[encryptionConfigHash] != attested.EncryptionConfig {
			return false
		}
	}
	return true
}

//go:build integration

package testkit

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	auth "k8s.io/api/authentication/v1"
	core "k8s.io/api/core/v1"
	netapi "k8s.io/api/networking/v1"
	rbac "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	coreclient "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

const hostKubeconfig = "/etc/rancher/k3s/k3s.yaml"

// Namespace gives tests a namespace name and a client limited to its ConfigMaps.
type Namespace struct {
	Name   string
	UID    types.UID
	Client coreclient.CoreV1Interface
}

// K3s provisions a restricted namespace on the explicitly selected k3s.
func K3s(t testing.TB) (context.Context, Namespace) {
	t.Helper()
	run := newLiveRun(t, "CODENAME_TEST_K3S")
	kubeconfig := os.Getenv("CODENAME_K3S_FIXTURE_CONFIG")
	if kubeconfig == "" {
		kubeconfig = os.Getenv("CODENAME_HOST_KUBECONFIG")
	}
	if kubeconfig == "" {
		kubeconfig = hostKubeconfig
	}
	if os.Getenv("KUBECONFIG") != kubeconfig {
		t.Fatalf("KUBECONFIG=%s required", kubeconfig)
	}
	config, admin, err := OpenK3s(kubeconfig)
	if err != nil {
		t.Fatal(err)
	}
	namespace, err := run.namespace(admin, config)
	if err != nil {
		t.Fatal(err)
	}
	return run.ctx, namespace
}

func (run liveRun) namespace(admin *kubernetes.Clientset, config *rest.Config) (Namespace, error) {
	namespaces := admin.CoreV1().Namespaces()
	var uid types.UID
	run.cleanup(func(ctx context.Context) error {
		return run.removeNamespace(ctx, namespaces, uid)
	})
	labels := run.labels()
	labels["pod-security.kubernetes.io/enforce"] = "restricted"
	labels["pod-security.kubernetes.io/enforce-version"] = "v1.37"
	created, err := namespaces.Create(run.ctx, &core.Namespace{
		ObjectMeta: meta.ObjectMeta{Name: run.name, Labels: labels},
	}, meta.CreateOptions{})
	if err != nil {
		return Namespace{}, err
	}
	uid = created.UID
	if err := run.namespacePolicy(admin); err != nil {
		return Namespace{}, err
	}
	limited, err := K3sServiceAccount(run.ctx, admin, config, run.name, "probe")
	if err != nil {
		return Namespace{}, err
	}
	client, err := coreclient.NewForConfig(limited)
	return Namespace{Name: created.Name, UID: created.UID, Client: client}, err
}

// OpenK3s loads explicit fixture credentials with certificate verification.
func OpenK3s(kubeconfig string) (*rest.Config, *kubernetes.Clientset, error) {
	if kubeconfig == "" {
		return nil, nil, errors.New("fixture requires an explicit k3s kubeconfig")
	}
	config, err := clientcmd.BuildConfigFromFlags("", kubeconfig)
	if err != nil {
		return nil, nil, err
	}
	if config.Insecure || (config.CAFile == "" && len(config.CAData) == 0) || !strings.HasPrefix(config.Host, "https://") {
		return nil, nil, errors.New("fixture k3s requires verified TLS")
	}
	config.Timeout = 10 * time.Second
	admin, err := kubernetes.NewForConfig(config)
	return config, admin, err
}

// K3sServiceAccount exchanges fixture admin credentials for a short-lived token.
func K3sServiceAccount(ctx context.Context, admin kubernetes.Interface, config *rest.Config, namespace, name string) (*rest.Config, error) {
	token, err := admin.CoreV1().ServiceAccounts(namespace).CreateToken(ctx, name, &auth.TokenRequest{
		Spec: auth.TokenRequestSpec{ExpirationSeconds: new(int64(600))},
	}, meta.CreateOptions{})
	if err != nil {
		return nil, err
	}
	if token.Status.Token == "" {
		return nil, errors.New("empty fixture service account token")
	}
	limited := rest.AnonymousClientConfig(config)
	limited.BearerToken = token.Status.Token
	return limited, nil
}

// SecretsEncryptionAttestation is what the operator records on the
// environment namespace after verifying Secret encryption on the k3s servers.
type SecretsEncryptionAttestation struct {
	Target           string    `json:"target"`
	ObservedAt       time.Time `json:"observedAt"`
	EncryptionConfig string    `json:"encryptionConfig"`
	Result           string    `json:"result"`
}

// AttestSecretsEncryption records the attestation on the namespace as the
// operator does, or removes it when attestation is nil.
func AttestSecretsEncryption(ctx context.Context, admin kubernetes.Interface, namespace string, attestation *SecretsEncryptionAttestation) error {
	var value any
	if attestation != nil {
		raw, err := json.Marshal(attestation)
		if err != nil {
			return err
		}
		value = string(raw)
	}
	patch, err := json.Marshal(map[string]any{"metadata": map[string]any{"annotations": map[string]any{
		"codename.example/secrets-encryption": value}}})
	if err != nil {
		return err
	}
	_, err = admin.CoreV1().Namespaces().Patch(ctx, namespace, types.MergePatchType, patch, meta.PatchOptions{})
	return err
}

// K3sEncryptionHash is the encryption configuration hash the k3s servers
// publish, or "" when none does.
func K3sEncryptionHash(ctx context.Context, admin kubernetes.Interface) (string, error) {
	servers, err := admin.CoreV1().Nodes().List(ctx, meta.ListOptions{LabelSelector: "node-role.kubernetes.io/control-plane"})
	if err != nil {
		return "", err
	}
	published := ""
	for _, server := range servers.Items {
		published = server.Annotations["k3s.io/encryption-config-hash"]
	}
	return published, nil
}

func (run liveRun) namespacePolicy(admin *kubernetes.Clientset) error {
	no := false
	account := &core.ServiceAccount{
		ObjectMeta: meta.ObjectMeta{Name: "probe"}, AutomountServiceAccountToken: &no,
	}
	if _, err := admin.CoreV1().ServiceAccounts(run.name).Create(run.ctx, account, meta.CreateOptions{}); err != nil {
		return err
	}
	role := &rbac.Role{
		ObjectMeta: meta.ObjectMeta{Name: "probe"},
		Rules: []rbac.PolicyRule{{APIGroups: []string{""}, Resources: []string{"configmaps"},
			Verbs: []string{"get", "list", "create", "delete"}}},
	}
	if _, err := admin.RbacV1().Roles(run.name).Create(run.ctx, role, meta.CreateOptions{}); err != nil {
		return err
	}
	binding := &rbac.RoleBinding{
		ObjectMeta: meta.ObjectMeta{Name: "probe"},
		RoleRef:    rbac.RoleRef{APIGroup: rbac.GroupName, Kind: "Role", Name: "probe"},
		Subjects:   []rbac.Subject{{Kind: "ServiceAccount", Name: "probe", Namespace: run.name}},
	}
	if _, err := admin.RbacV1().RoleBindings(run.name).Create(run.ctx, binding, meta.CreateOptions{}); err != nil {
		return err
	}
	policy := &netapi.NetworkPolicy{
		ObjectMeta: meta.ObjectMeta{Name: "deny-all"},
		Spec: netapi.NetworkPolicySpec{PolicyTypes: []netapi.PolicyType{
			netapi.PolicyTypeIngress, netapi.PolicyTypeEgress,
		}},
	}
	_, err := admin.NetworkingV1().NetworkPolicies(run.name).Create(run.ctx, policy, meta.CreateOptions{})
	return err
}

func (run liveRun) removeNamespace(ctx context.Context, namespaces coreclient.NamespaceInterface, uid types.UID) error {
	current, err := namespaces.Get(ctx, run.name, meta.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if current.Labels[runLabel] != run.name || (uid != "" && current.UID != uid) {
		return errors.New("namespace cleanup refused: ownership mismatch")
	}
	ownedUID := current.UID
	err = namespaces.Delete(ctx, run.name, meta.DeleteOptions{Preconditions: &meta.Preconditions{UID: &ownedUID}})
	if err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	return waitReady(ctx, func(ctx context.Context) error {
		_, err := namespaces.Get(ctx, run.name, meta.GetOptions{})
		if apierrors.IsNotFound(err) {
			return nil
		}
		return errors.New("namespace still present")
	})
}

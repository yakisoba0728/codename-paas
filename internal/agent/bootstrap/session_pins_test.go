package bootstrap

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

func TestRuntimeSessionPinsRejectWrongAuthority(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	config := pinFixture(t, public, private, public)
	pins, err := config.loadPins()
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("current work")
	signature := ed25519.Sign(private, message)
	if err := pins.verify(t.Context(), config.CPKeyID, message, signature); err != nil {
		t.Fatal(err)
	}
	if err := pins.verify(t.Context(), "other-key", message, signature); !errors.Is(err, workcodec.ErrWorkDenied) {
		t.Fatalf("unexpected key accepted: %v", err)
	}
	signature[0] ^= 1
	if err := pins.verify(t.Context(), config.CPKeyID, message, signature); !errors.Is(err, workcodec.ErrWorkDenied) {
		t.Fatalf("modified signature accepted: %v", err)
	}
	for _, mutate := range []func(*runtimeSessionConfig){
		func(c *runtimeSessionConfig) { c.RootFingerprint = hex.EncodeToString(make([]byte, 32)) },
		func(c *runtimeSessionConfig) { c.CPPublicKey = "abcd" },
	} {
		bad := config
		mutate(&bad)
		if _, err := bad.loadPins(); !errors.Is(err, errcode.AGENT001) {
			t.Fatalf("an invalid authority was accepted: %v", err)
		}
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pinFixture(t, &other.PublicKey, other, public).loadPins(); !errors.Is(err, errcode.AGENT001) {
		t.Fatalf("a non-Ed25519 agent key was accepted: %v", err)
	}
}

func pinFixture(t *testing.T, public, private any, cp ed25519.PublicKey) runtimeSessionConfig {
	t.Helper()
	template := &x509.Certificate{SerialNumber: big.NewInt(1)}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cert := filepath.Join(dir, "certificate.pem")
	keyFile := filepath.Join(dir, "key.pem")
	for _, file := range []struct {
		name, kind string
		data       []byte
	}{{cert, "CERTIFICATE", certificate}, {keyFile, "PRIVATE KEY", key}} {
		if err := os.WriteFile(file.name, pem.EncodeToMemory(&pem.Block{Type: file.kind, Bytes: file.data}), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	digest := sha256.Sum256(certificate)
	return runtimeSessionConfig{CertificateFile: cert, KeyFile: keyFile, RootFile: cert, RootFingerprint: hex.EncodeToString(digest[:]),
		CPPublicKey: hex.EncodeToString(cp), CPKeyID: "fixture-key"}
}

func TestRuntimeSessionSelectsOnlyItsProvisionedRole(t *testing.T) {
	for _, fixture := range []struct {
		name   string
		config RuntimeConfig
		role   workcodec.AgentRole
		target workcodec.TargetKind
	}{
		{"Docker", RuntimeConfig{Role: work.RoleWorkload, DockerSocket: "/fixture.sock"}, workcodec.WorkloadRole, workcodec.ServerTarget},
		{"connector", RuntimeConfig{Role: work.RoleClusterConnector, Kubernetes: &KubernetesRuntimeConfig{}}, workcodec.ClusterConnector, workcodec.ClusterTarget},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			hello := new(workcodec.Hello)
			bind, action := sessionAction(fixture.config, hello, nil)
			if bind == nil || action != work.ActionEnsureRevision || hello.TargetKind != fixture.target || len(hello.Roles) != 1 || hello.Roles[0] != fixture.role {
				t.Fatalf("wrong runtime role: %v %v %v", action, hello.TargetKind, hello.Roles)
			}
		})
	}
	if bind, _ := sessionAction(RuntimeConfig{Role: work.RoleWorkload, Kubernetes: &KubernetesRuntimeConfig{}}, new(workcodec.Hello), nil); bind != nil {
		t.Fatal("a Docker agent used connector registration")
	}
}

// The product gateway and signer negotiate with the Docker compatibility. A
// runtime agent they cannot negotiate with is held observe-only and drops every
// signed work without a receipt.
func TestRuntimeSessionNegotiatesWithTheProductControlPlane(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	session := pinFixture(t, public, private, public)
	session.Organization, session.EnrollmentGeneration, session.TrustGeneration = work.ID{1}, 1, 1
	session.KeyID, session.Version = "fixture-agent", "0.1.0"
	for name, config := range map[string]RuntimeConfig{
		"Docker":    {Role: work.RoleWorkload, DockerSocket: "/fixture.sock"},
		"connector": {Role: work.RoleClusterConnector, Kubernetes: &KubernetesRuntimeConfig{}},
	} {
		t.Run(name, func(t *testing.T) {
			config.Installation, config.JournalPath = work.ID{2}, filepath.Join(t.TempDir(), "journal.db")
			config.Target = work.TargetRef{TargetID: work.ID{3}, AgentID: work.ID{4}}
			underlying := struct{ runtime.RuntimeExecutor }{}
			components, err := session.bind(t.Context(), config, RuntimeComponents{Executor: underlying})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = components.Close() })
			hello := workcodec.Clone(components.session.runner.Identity)
			components.session.runner.Compatibility.Apply(hello)
			if config.Role == work.RoleWorkload &&
				(components.session.pulls == nil || components.session.reports.executor != underlying ||
					!slices.Contains(hello.GetCapabilities(), workcodec.DockerServingCapability)) {
				t.Fatal("Docker work and serving reports did not bind to their respective runtimes")
			}
			if version, _, ok := workcodec.DockerCompatibility().Negotiate(hello); !ok || version != 1 {
				t.Fatalf("the product control plane negotiated protocol %d with a runtime %s agent", version, name)
			}
		})
	}
}

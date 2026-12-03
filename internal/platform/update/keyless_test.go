//go:build linux

package update

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/codename-dev/codename/internal/platform/execargv"
)

// The test binary doubles as a cosign stand-in that records what the verifier passes.
func TestMain(m *testing.M) {
	exe, err := os.Executable()
	if err != nil {
		panic(err)
	}
	if filepath.Base(exe) == "cosign" {
		os.Exit(fakeCosign(filepath.Dir(exe), os.Args[1:]))
	}
	os.Exit(m.Run())
}

type cosignCall struct {
	Args []string `json:"args"`
	Env  []string `json:"env"`
}

func fakeCosign(dir string, args []string) int {
	raw, err := json.Marshal(cosignCall{Args: args, Env: os.Environ()})
	if err != nil || os.WriteFile(filepath.Join(dir, "call.json"), raw, 0o600) != nil {
		return 3
	}
	if _, err := os.Stat(filepath.Join(dir, "reject")); err == nil {
		return 1
	}
	return 0
}

// installExecutable copies a binary into a private directory with a mode that
// execargv accepts whatever the caller's umask is.
func installExecutable(t *testing.T, from, name string) string {
	t.Helper()
	root, err := os.OpenRoot(filepath.Dir(from))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	binary, err := root.ReadFile(filepath.Base(from))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(privateDir(t), name)
	if err := os.WriteFile(path, binary, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestUPF09KeylessVerifierArgv(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cosign := installExecutable(t, exe, "cosign")
	trusted := filepath.Join(privateDir(t), "sigstore-trusted-root.json")
	if err := os.WriteFile(trusted, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	policy := KeylessPolicy{
		Executable: cosign, Identity: "https://github.com/codename-dev/codename/.github/workflows/release.yml@refs/heads/main",
		Issuer: "https://token.actions.githubusercontent.com", TrustedRoot: trusted,
	}
	verify, err := policy.verifier()
	if err != nil {
		t.Fatal(err)
	}
	if err := verify(t.Context(), "/state/verify/binary", "/state/verify/binary.sigstore.json"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(cosign), "call.json"))
	if err != nil {
		t.Fatal(err)
	}
	var call cosignCall
	if err := json.Unmarshal(raw, &call); err != nil {
		t.Fatal(err)
	}
	want := []string{"verify-blob", "--certificate-identity", policy.Identity, "--certificate-oidc-issuer", policy.Issuer,
		"--trusted-root", policy.TrustedRoot, "--offline", "--bundle", "/state/verify/binary.sigstore.json", "/state/verify/binary"}
	if !slices.Equal(call.Args, want) || len(call.Env) != 0 {
		t.Fatalf("cosign call\n got %q env %q\nwant %q", call.Args, call.Env, want)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(cosign), "reject"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verify(t.Context(), "/state/verify/binary", "/state/verify/binary.sigstore.json"); !errors.Is(err, execargv.ErrRun) {
		t.Fatalf("rejected signature: %v", err)
	}
	if err := verify(t.Context(), "binary", "/state/verify/binary.sigstore.json"); !errors.Is(err, execargv.ErrArgs) {
		t.Fatalf("relative artifact path: %v", err)
	}
	if err := os.Remove(filepath.Join(filepath.Dir(cosign), "call.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(trusted, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := verify(t.Context(), "/state/verify/binary", "/state/verify/binary.sigstore.json"); !errors.Is(err, ErrPolicy) {
		t.Fatalf("writable trusted root: %v", err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(cosign), "call.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cosign ran with an unsafe trusted root: %v", err)
	}
	for name, change := range map[string]func(*KeylessPolicy){
		"no-identity":           func(p *KeylessPolicy) { p.Identity = "" },
		"no-issuer":             func(p *KeylessPolicy) { p.Issuer = "" },
		"relative-trusted-root": func(p *KeylessPolicy) { p.TrustedRoot = "sigstore-trusted-root.json" },
		"relative-executable":   func(p *KeylessPolicy) { p.Executable = "cosign" },
	} {
		broken := policy
		change(&broken)
		if _, err := broken.verifier(); err == nil {
			t.Errorf("%s: policy accepted", name)
		}
	}
}

// TestUPF09RealCosign runs the production argv against the pinned cosign
// (scripts/ci/install-tool cosign) with the public Sigstore bundle of the
// cosign v3.1.6 release checksums and the Sigstore public-good trusted root.
func TestUPF09RealCosign(t *testing.T) {
	source := os.Getenv("CODENAME_TEST_COSIGN")
	if source == "" {
		t.Skip("CODENAME_TEST_COSIGN is not set")
	}
	data, err := filepath.Abs(filepath.Join("testdata", "sigstore"))
	if err != nil {
		t.Fatal(err)
	}
	artifact, bundle := filepath.Join(data, "cosign_checksums.txt"), filepath.Join(data, "cosign_checksums.txt.sigstore.json")
	root, err := os.ReadFile("testdata/sigstore/trusted_root.json")
	if err != nil {
		t.Fatal(err)
	}
	trusted := filepath.Join(privateDir(t), "trusted_root.json")
	if err := os.WriteFile(trusted, root, 0o644); err != nil {
		t.Fatal(err)
	}
	policy := KeylessPolicy{
		Executable: installExecutable(t, source, "cosign"), Identity: "keyless@projectsigstore.iam.gserviceaccount.com",
		Issuer: "https://accounts.google.com", TrustedRoot: trusted,
	}
	check := func(policy KeylessPolicy, artifact string) error {
		verify, err := policy.verifier()
		if err != nil {
			t.Fatal(err)
		}
		return verify(t.Context(), artifact, bundle)
	}
	if err := check(policy, artifact); err != nil {
		t.Fatalf("valid public bundle rejected: %v", err)
	}
	raw, err := os.ReadFile("testdata/sigstore/cosign_checksums.txt")
	if err != nil {
		t.Fatal(err)
	}
	tampered := filepath.Join(privateDir(t), "tampered.txt")
	if err := os.WriteFile(tampered, append(raw, 'x'), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := check(policy, tampered); err == nil {
		t.Error("tampered artifact accepted")
	}
	identity := policy
	identity.Identity = "https://github.com/codename-dev/codename/.github/workflows/rc.yml@refs/heads/main"
	if err := check(identity, artifact); err == nil {
		t.Error("foreign identity accepted")
	}
	issuer := policy
	issuer.Issuer = "https://token.actions.githubusercontent.com"
	if err := check(issuer, artifact); err == nil {
		t.Error("foreign issuer accepted")
	}
}

package agent

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/buildkit"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

var errStage = errors.New("fixture stage failed")

type stagedSource struct {
	t       *testing.T
	fail    bool
	cancel  context.CancelFunc
	context string
}

func (s *stagedSource) CheckoutWithReadToken(ctx context.Context, _ int64, _ string, _ secretvalue.Value, _, _, destination string) error {
	s.context = destination
	if err := os.WriteFile(filepath.Join(destination, "Dockerfile"), []byte("FROM scratch\n"), 0o600); err != nil {
		s.t.Fatal(err)
	}
	if s.cancel != nil {
		s.cancel()
		return ctx.Err()
	}
	if s.fail {
		return errStage
	}
	return nil
}

type stagedHost struct {
	t        *testing.T
	fail     bool
	cancel   context.CancelFunc
	artifact buildkit.Artifact
}

const testPrefix = "cn-test-"

func (stagedHost) ResourcePrefix() string { return testPrefix }

func (h stagedHost) Build(ctx context.Context, request buildkit.Request) (buildkit.Artifact, error) {
	// Startup recovery of this builder must be able to find the checkout by name.
	name, err := checkoutName(testPrefix)
	if err != nil || !name.MatchString(filepath.Base(filepath.Dir(request.ContextDir))) {
		h.t.Fatalf("checkout %q is not named for builder %q: %v", request.ContextDir, testPrefix, err)
	}
	switch {
	case h.cancel != nil:
		h.cancel()
		return buildkit.Artifact{}, ctx.Err()
	case h.fail:
		return buildkit.Artifact{}, errors.Join(buildkit.ErrBuild, errStage)
	}
	return h.artifact, nil
}

// ociArtifact writes the smallest export that publishBuild reads: one manifest blob.
func ociArtifact(t *testing.T, dir string) buildkit.Artifact {
	t.Helper()
	manifest := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{},"layers":[]}`)
	digest := sha256.Sum256(manifest)
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	file, err := root.Create("image.oci.tar")
	if err != nil {
		t.Fatal(err)
	}
	archive := tar.NewWriter(file)
	err = archive.WriteHeader(&tar.Header{Name: "blobs/sha256/" + hex.EncodeToString(digest[:]), Mode: 0o644, Size: int64(len(manifest))})
	if err == nil {
		_, err = archive.Write(manifest)
	}
	if err = errors.Join(err, archive.Close(), file.Close()); err != nil {
		t.Fatal(err)
	}
	return buildkit.Artifact{Path: filepath.Join(dir, "image.oci.tar"), Digest: runtime.Digest(digest)}
}

// registryHolding answers every request as a registry that already holds the manifest.
func registryHolding(digest runtime.Digest) outboundRequest {
	return func(context.Context, string, string, string, map[string][]string, []byte) (int, map[string][]string, []byte, error) {
		return 200, map[string][]string{"Docker-Content-Digest": {"sha256:" + hex.EncodeToString(digest[:])}}, nil, nil
	}
}

func refusingRegistry(context.Context, string, string, string, map[string][]string, []byte) (int, map[string][]string, []byte, error) {
	return 500, nil, nil, nil
}

func checkouts(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), checkoutPattern) {
			names = append(names, entry.Name())
		}
	}
	return names
}

type checkoutOutcome struct {
	name                     string
	checkoutFails, hostFails bool
	cancelCheckout           bool
	cancelBuild              bool
	registry                 func(runtime.Digest) outboundRequest
	success                  bool
}

// run builds in a fresh temporary directory and returns that directory and the checkout path.
func (test checkoutOutcome) run(t *testing.T) (string, string, runtime.Digest, work.Digest, error) {
	t.Helper()
	artifact := ociArtifact(t, t.TempDir())
	temp := t.TempDir()
	t.Setenv("TMPDIR", temp)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	source := &stagedSource{t: t, fail: test.checkoutFails}
	host := stagedHost{t: t, fail: test.hostFails, artifact: artifact}
	if test.cancelCheckout {
		source.cancel = cancel
	}
	if test.cancelBuild {
		host.cancel = cancel
	}
	send := refusingRegistry
	if test.registry != nil {
		send = test.registry(artifact.Digest)
	}
	digest, err := Build{Repository: "https://registry.example.test/fixture/app"}.Run(ctx, source, host, send)
	return temp, source.context, artifact.Digest, digest, err
}

func TestRunRemovesCheckoutOnEveryOutcome(t *testing.T) {
	cases := []checkoutOutcome{
		{name: "success", registry: registryHolding, success: true},
		{name: "checkout failure", checkoutFails: true},
		{name: "build failure", hostFails: true},
		{name: "publish failure", registry: func(runtime.Digest) outboundRequest { return refusingRegistry }},
		{name: "canceled during checkout", cancelCheckout: true},
		{name: "canceled during build", cancelBuild: true},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			temp, checkout, want, digest, err := test.run(t)
			if test.success != (err == nil) || test.success != (digest == work.Digest(want)) || errors.Is(err, buildkit.ErrCleanup) {
				t.Fatalf("Run = %v, %v", digest, err)
			}
			if (test.cancelCheckout || test.cancelBuild) && !errors.Is(err, context.Canceled) {
				t.Fatalf("canceled build returned %v", err)
			}
			if !strings.HasPrefix(checkout, temp+string(filepath.Separator)+checkoutPattern) {
				t.Fatalf("checkout did not use the temporary directory: %q", checkout)
			}
			if left := checkouts(t, temp); len(left) != 0 {
				t.Fatalf("checkout left behind: %v", left)
			}
		})
	}
}

func TestSweepCheckoutsRemovesOnlyThisBuildersCheckouts(t *testing.T) {
	temp := t.TempDir()
	t.Setenv("TMPDIR", temp)
	mkdir := func(name string) string {
		t.Helper()
		path := filepath.Join(temp, name)
		if err := os.MkdirAll(filepath.Join(path, "context", "nested"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(path, "context", "nested", "Dockerfile"), []byte("FROM scratch\n"), 0o400); err != nil {
			t.Fatal(err)
		}
		return path
	}
	first, second := mkdir(checkoutPattern+testPrefix+"111"), mkdir(checkoutPattern+testPrefix+"222")
	other := mkdir(checkoutPattern + "cn-other-333")
	extended := mkdir(checkoutPattern + testPrefix + "x-444")
	unrelated := mkdir(checkoutPattern + testPrefix + "keep")
	outside := mkdir("outside")
	link := filepath.Join(temp, checkoutPattern+testPrefix+"555")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(temp, checkoutPattern+testPrefix+"666")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	removed, err := SweepCheckouts(testPrefix)
	if err != nil || removed != 2 {
		t.Fatalf("SweepCheckouts = %d, %v", removed, err)
	}
	for path, want := range map[string]bool{
		first: false, second: false, other: true, extended: true, unrelated: true, link: true, file: true,
		filepath.Join(outside, "context", "nested", "Dockerfile"): true,
	} {
		if _, err := os.Lstat(path); (err == nil) != want {
			t.Errorf("%s present=%v, want %v", path, err == nil, want)
		}
	}
	for _, prefix := range []string{"", "cn-test"} {
		if _, err := SweepCheckouts(prefix); !errors.Is(err, buildkit.ErrInput) {
			t.Errorf("SweepCheckouts(%q) = %v", prefix, err)
		}
	}
}

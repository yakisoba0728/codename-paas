//go:build linux

package upgrade

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"

	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/platform/update"
)

// frozenRelease holds the signed repository that TestFreezeReleaseFixture in
// internal/platform/update writes (06 §7.1).
var frozenRelease = filepath.Join("testdata", "frozen-release")

// fakeCosign stands in for keyless verification of the frozen releases, whose
// bundles hold the SHA-256 of the signed binary.
func fakeCosign(root string, args []string) int {
	if len(args) < 2 {
		return 2
	}
	bundle, err := os.ReadFile(args[len(args)-2])
	binary, readErr := os.ReadFile(args[len(args)-1])
	sum := sha256.Sum256(binary)
	if err != nil || readErr != nil || string(bundle) != hex.EncodeToString(sum[:]) {
		return 1
	}
	return appendLine(root, "cosign.log", hex.EncodeToString(sum[:]))
}

func frozenDigest(t *testing.T, version string) string {
	t.Helper()
	raw, err := readIn(frozenRelease, filepath.Join("targets", "stable", "linux", runtime.GOARCH, update.Server, version))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// frozenRepository configures the repository as codename-server upgrade does
// and serves the metadata generation that *generation names.
func frozenRepository(t *testing.T, dir string, generation *string, artifact func(string) string) update.Repository {
	t.Helper()
	anchor, err := readIn(frozenRelease, "root.json")
	if err != nil {
		t.Fatal(err)
	}
	rootFile := filepath.Join(dir, "root.json")
	if err := os.WriteFile(rootFile, anchor, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "trusted_root.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(anchor)
	cfg := update.Config{
		Repository: "https://releases.example.net/release", RootFile: rootFile,
		RootSHA256: hex.EncodeToString(sum[:]), Channel: "stable",
		StateDir: filepath.Join(dir, "state"), Component: update.Server,
		Keyless: update.KeylessPolicy{
			Executable: filepath.Join(dir, "tools", "cosign"), Issuer: "https://token.actions.githubusercontent.com",
			Identity:    "https://github.com/codename-dev/codename/.github/workflows/release.yml@refs/heads/main",
			TrustedRoot: filepath.Join(dir, "trusted_root.json"),
		},
	}
	repo, err := update.NewRepository(cfg, func(_ context.Context, raw string, _ int64) (int, []byte, error) {
		address, err := url.Parse(raw)
		if err != nil {
			return 0, nil, err
		}
		name := strings.TrimPrefix(address.Path, "/release/")
		if role, ok := strings.CutPrefix(name, "metadata/"); ok {
			name = *generation + "/" + role
		}
		if artifact != nil {
			name = artifact(name)
		}
		data, err := readIn(frozenRelease, filepath.FromSlash(name))
		if errors.Is(err, os.ErrNotExist) {
			return 404, nil, nil
		}
		return 200, data, err
	}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	return repo
}

// TestE2E18FrozenReleaseJourney is the VM-less part of E2E-18 (06 §7.1, QR-08).
// The frozen signed v1.0.0 is verified and installed; the frozen v1.1.0
// candidate fails health and rolls back, applies, is reverted inside its
// signed compatibility window and applies again. Every run opens the signed
// repository and goes through the native hook, systemctl, the staged
// candidate's expand and the binary on disk.
func TestE2E18FrozenReleaseJourney(t *testing.T) {
	exe := testExecutable(t)
	dir := fixture(t, exe)
	if err := os.Link(exe, filepath.Join(dir, "tools", "cosign")); err != nil {
		t.Fatal(err)
	}
	generation := "1"
	repo := frozenRepository(t, dir, &generation, nil)
	unlock, err := update.Lock(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(unlock)
	open := func() *update.View {
		view, err := repo.Open(t.Context())
		if err != nil {
			t.Fatalf("frozen generation %s: %v", generation, err)
		}
		return view
	}
	host := fixtureHost(dir)
	installed, err := open().Download(t.Context(), priorVersion, nil)
	if err != nil {
		t.Fatalf("frozen %s: %v", priorVersion, err)
	}
	if err := update.WriteFile(host.binary, installed, 0o755); err != nil {
		t.Fatal(err)
	}
	generation = "2"

	run := Coordinator{Host: host, Fence: DatabaseFence{Store: fileFence{path: filepath.Join(dir, "fence.json")}, Installation: fixtureInstallation}, Now: time.Now}
	apply := func(view *update.View) error { return run.Apply(t.Context(), view, false) }
	revert := func(view *update.View) error { return run.Revert(t.Context(), view) }
	prior, next := frozenDigest(t, priorVersion), frozenDigest(t, nextVersion)
	upgrade := []string{"preflight " + nextVersion, "backup " + nextVersion, "health " + nextVersion}
	for _, step := range []struct {
		name, fail   string
		run          func(*update.View) error
		want         error
		binary, held string
		trail, hooks []string
	}{
		{"candidate-fails-health", "health " + nextVersion, apply, execargv.ErrRun, priorVersion, nextVersion,
			[]string{"#1:started@backup", "#1:rolled_back@health"}, append(upgrade, "health "+priorVersion)},
		{"operator-applies", "", apply, nil, nextVersion, "", []string{"#2:started@backup", "#2:succeeded@health"}, upgrade},
		{"compatible-revert", "", revert, nil, priorVersion, nextVersion,
			[]string{"#3:started@revert", "#3:rolled_back@revert"}, []string{"health " + priorVersion}},
		{"re-upgrade", "", apply, nil, nextVersion, "", []string{"#4:started@backup", "#4:succeeded@health"}, upgrade},
	} {
		if err := os.WriteFile(filepath.Join(dir, "fail"), []byte(step.fail), 0o600); err != nil {
			t.Fatal(err)
		}
		before := inspect(t, dir)
		err := step.run(open())
		after := inspect(t, dir)
		j, loadErr := host.Load()
		if !errors.Is(err, step.want) || loadErr != nil || after.binary != step.binary+" frozen\n" || j.Held.Version != step.held ||
			after.locked || after.open || len(after.temps) != 0 || after.restarts-before.restarts != prefixed(step.hooks, "health ") ||
			!reflect.DeepEqual(after.trail[len(before.trail):], step.trail) || !reflect.DeepEqual(after.hooks[len(before.hooks):], step.hooks) {
			t.Fatalf("%s: %v %v\n%+v\nheld %+v", step.name, err, loadErr, after, j.Held)
		}
	}
	verified := lines(t, dir, "cosign.log")
	want := []string{prior, next, prior, next, prior, next}
	if !reflect.DeepEqual(verified, want) {
		t.Fatalf("keyless verifications\n got %q\nwant %q", verified, want)
	}
}

func TestReleaseVerificationAdvisories(t *testing.T) {
	t.Run("UP-F-02/GHSA-gjqq-6r35-w3r8/v0.1_CP", func(t *testing.T) {
		exe := testExecutable(t)
		dir := fixture(t, exe)
		if err := os.Link(exe, filepath.Join(dir, "tools", "cosign")); err != nil {
			t.Fatal(err)
		}
		generation, substituted := "1", ""
		repo := frozenRepository(t, dir, &generation, func(name string) string {
			if substituted != "" && strings.Contains(name, "/"+nextVersion) {
				return strings.Replace(name, "/"+nextVersion, "/"+substituted, 1)
			}
			return name
		})
		open := func() *update.View {
			view, err := repo.Open(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			return view
		}
		host := fixtureHost(dir)
		installed, err := open().Download(t.Context(), priorVersion, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := update.WriteFile(host.binary, installed, 0o755); err != nil {
			t.Fatal(err)
		}
		run := Coordinator{Host: host, Fence: DatabaseFence{Store: fileFence{path: filepath.Join(dir, "fence.json")}, Installation: fixtureInstallation}, Now: time.Now}
		generation, substituted = "2", priorVersion
		before := inspect(t, dir)
		if err := run.Apply(t.Context(), open(), false); !errors.Is(err, &metadata.ErrLengthOrHashMismatch{}) {
			t.Fatalf("signed metadata accepted an artifact with a different digest: %v", err)
		}
		after := inspect(t, dir)
		if after.binary != before.binary || after.restarts != before.restarts || after.locked || after.open || after.progress ||
			len(after.temps) != 0 || !reflect.DeepEqual(after.hooks, before.hooks) || !reflect.DeepEqual(after.expands, before.expands) {
			t.Fatalf("verification failure crossed the transition boundary: before %+v, after %+v", before, after)
		}
		t.Logf("candidate %s digest mismatch: installed bytes unchanged, executions and service restarts 0", nextVersion)

		substituted = ""
		if err := run.Apply(t.Context(), open(), false); err != nil {
			t.Fatal(err)
		}
		if live := inspect(t, dir); live.binary != nextVersion+" frozen\n" || live.restarts != before.restarts+1 || live.open {
			t.Fatalf("verified artifact did not become active: %+v", live)
		}
		t.Logf("verified candidate %s installed and activated once", nextVersion)
	})
}

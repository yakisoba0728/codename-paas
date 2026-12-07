//go:build linux

package update

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"
)

// UP-F-09 adversarial rehearsals. Each case starts from an accepted v1 state
// (root v1, targets/snapshot/timestamp v1) and then serves attacker metadata.

type rootSpec struct {
	version   int64
	roles     map[string][]*metadata.Key
	threshold map[string]int
}

func (f fixture) buildRoot(t *testing.T, spec rootSpec, signers ...signingKey) []byte {
	t.Helper()
	doc := metadata.Root(f.expiry)
	doc.Signed.Version = spec.version
	doc.Signed.ConsistentSnapshot = false
	for role, keys := range spec.roles {
		for _, key := range keys {
			if err := doc.Signed.AddKey(key, role); err != nil {
				t.Fatal(err)
			}
		}
		if threshold, ok := spec.threshold[role]; ok {
			doc.Signed.Roles[role].Threshold = threshold
		}
	}
	return signed(t, doc, signers...)
}

func publicKeys(keys ...signingKey) []*metadata.Key {
	out := make([]*metadata.Key, 0, len(keys))
	for _, key := range keys {
		out = append(out, key.key)
	}
	return out
}

func (f fixture) roles(root, targets []signingKey, timestamp ...*metadata.Key) map[string][]*metadata.Key {
	if timestamp == nil {
		timestamp = publicKeys(f.timestamp)
	}
	return map[string][]*metadata.Key{
		metadata.ROOT: publicKeys(root...), metadata.TARGETS: publicKeys(targets...),
		metadata.SNAPSHOT: publicKeys(f.snapshot), metadata.TIMESTAMP: timestamp,
	}
}

// describedTargets signs a targets document with an explicit release description per name.
func (f fixture) describedTargets(t *testing.T, version int64, entries map[string]Release, payload map[string]string, signers ...signingKey) []byte {
	t.Helper()
	doc := metadata.Targets(f.expiry)
	doc.Signed.Version = version
	prefix := path.Join(f.release.Channel, f.release.OS, f.release.Arch, f.release.Component)
	for suffix, data := range payload {
		name := path.Join(prefix, suffix)
		release, ok := entries[suffix]
		if !ok {
			release = f.release
		}
		custom, err := json.Marshal(release)
		if err != nil {
			t.Fatal(err)
		}
		doc.Signed.Targets[name] = &metadata.TargetFiles{Path: name, Length: int64(len(data)), Hashes: digestFor([]byte(data)), Custom: new(json.RawMessage(custom))}
		f.lookup["/release/targets/"+name] = []byte(data)
	}
	return signed(t, doc, signers...)
}

func (f fixture) publishLinks(t *testing.T, tsVersion, snapVersion, targetsVersion int64, targets []byte, snapshotKey, timestampKey signingKey) {
	t.Helper()
	snapshot := metadata.Snapshot(f.expiry)
	snapshot.Signed.Version = snapVersion
	snapshot.Signed.Meta["targets.json"] = link(targetsVersion, targets)
	raw := signed(t, snapshot, snapshotKey)
	ts := metadata.Timestamp(f.expiry)
	ts.Signed.Version = tsVersion
	ts.Signed.Meta["snapshot.json"] = link(snapVersion, raw)
	f.lookup["/release/metadata/timestamp.json"] = signed(t, ts, timestampKey)
	f.lookup["/release/metadata/snapshot.json"] = raw
	f.lookup["/release/metadata/targets.json"] = targets
}

func accepted(t *testing.T, component string) (fixture, Repository) {
	t.Helper()
	f := newFixture(t, component)
	f.publish(t, 1, f.targets(t, 1, f.target[0]))
	repo := f.repository(t, acceptSignature)
	if _, err := repo.Open(t.Context()); err != nil {
		t.Fatalf("baseline v1 rejected: %v", err)
	}
	return f, repo
}

func storedRootVersion(t *testing.T, repo Repository) int64 {
	t.Helper()
	raw, err := metadataStore(repo.policy.StateDir).Load(t.Context(), metadata.ROOT)
	if err != nil {
		t.Fatal(err)
	}
	root, err := metadata.Root().FromBytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	return root.Signed.Version
}

// verifyLatest opens the repository and downloads the latest release, which
// moves the release floor when keyless verification passes.
func verifyLatest(t *testing.T, repo Repository) (*View, error) {
	t.Helper()
	view, err := repo.Open(t.Context())
	if err != nil {
		return nil, err
	}
	_, err = view.Download(t.Context(), view.Latest().Version, nil)
	return view, err
}

func TestUPF09SnapshotAndTargetsRollback(t *testing.T) {
	for _, scenario := range []struct {
		name              string
		snapshot, targets int64
	}{{"snapshot-version-rollback", 1, 1}, {"targets-version-rollback", 3, 1}} {
		t.Run(scenario.name, func(t *testing.T) {
			f, repo := accepted(t, Server)
			f.publish(t, 2, f.targets(t, 2, f.target[0]))
			if _, err := repo.Open(t.Context()); err != nil {
				t.Fatal(err)
			}
			f.publishLinks(t, 3, scenario.snapshot, scenario.targets, f.targets(t, 1, f.target[0]), f.snapshot, f.timestamp)
			if _, err := repo.Open(t.Context()); !errors.Is(err, &metadata.ErrBadVersionNumber{}) {
				t.Fatalf("rolled-back metadata: %v", err)
			}
		})
	}
}

func TestUPF09MixAndMatch(t *testing.T) {
	payload := map[string]string{"latest": "candidate", "v1.1.0": "candidate", "v1.1.0.sigstore.json": "bundle"}
	cases := map[string]func(Release) map[string]Release{
		"other-component": func(r Release) map[string]Release {
			r.Component = Agent
			return map[string]Release{"latest": r, "v1.1.0": r}
		},
		"other-os": func(r Release) map[string]Release {
			r.OS = "windows"
			return map[string]Release{"latest": r, "v1.1.0": r}
		},
		"other-arch": func(r Release) map[string]Release {
			r.Arch = map[string]string{"amd64": "arm64", "arm64": "amd64"}[runtime.GOARCH]
			return map[string]Release{"latest": r, "v1.1.0": r}
		},
		"other-channel": func(r Release) map[string]Release {
			r.Channel = "beta"
			return map[string]Release{"latest": r, "v1.1.0": r}
		},
		"version-entry-describes-other-version": func(r Release) map[string]Release {
			r.Version = "v1.2.0"
			return map[string]Release{"v1.1.0": r}
		},
		"future-publication": func(r Release) map[string]Release {
			r.PublishedAt = time.Now().Add(time.Hour)
			r.ObservedSince = r.PublishedAt.Add(-49 * time.Hour)
			return map[string]Release{"latest": r, "v1.1.0": r}
		},
		"version-below-own-minimum": func(r Release) map[string]Release {
			r.MinSafeVersion = "v1.2.0"
			return map[string]Release{"latest": r, "v1.1.0": r}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f, repo := accepted(t, Server)
			f.publish(t, 2, f.describedTargets(t, 2, mutate(f.release), payload, f.target[0]))
			if _, err := verifyLatest(t, repo); !errors.Is(err, ErrPolicy) {
				t.Fatalf("mixed release description: %v", err)
			}
		})
	}
	t.Run("latest-and-version-digest-differ", func(t *testing.T) {
		f, repo := accepted(t, Server)
		f.publish(t, 2, f.describedTargets(t, 2, nil, map[string]string{"latest": "candidate", "v1.1.0": "other bytes", "v1.1.0.sigstore.json": "bundle"}, f.target[0]))
		if _, err := repo.Open(t.Context()); !errors.Is(err, ErrPolicy) {
			t.Fatalf("latest digest differing from its version entry: %v", err)
		}
	})
	t.Run("snapshot-from-other-repository", func(t *testing.T) {
		f, repo := accepted(t, Server)
		f.publishLinks(t, 2, 2, 2, f.targets(t, 2, f.target[0]), generate(t), f.timestamp)
		if _, err := repo.Open(t.Context()); !errors.Is(err, &metadata.ErrUnsignedMetadata{}) {
			t.Fatalf("snapshot signed by a foreign key: %v", err)
		}
	})
	t.Run("bundle-swapped", func(t *testing.T) {
		f, repo := accepted(t, Server)
		calls := 0
		repo.signature = func(context.Context, string, string) error { calls++; return nil }
		view, err := repo.Open(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		f.lookup["/release/targets/"+path.Join(view.prefix, "v1.1.0.sigstore.json")] = []byte("bundl3")
		if _, err := view.Download(t.Context(), "v1.1.0", nil); !errors.Is(err, &metadata.ErrLengthOrHashMismatch{}) || calls != 0 {
			t.Fatalf("swapped bundle reached keyless verification: err=%v calls=%d", err, calls)
		}
	})
	t.Run("oversized-bundle", func(t *testing.T) {
		f, repo := accepted(t, Server)
		f.publish(t, 2, f.describedTargets(t, 2, nil, map[string]string{"latest": "candidate", "v1.1.0": "candidate", "v1.1.0.sigstore.json": strings.Repeat("b", maxBundle+1)}, f.target[0]))
		if _, err := verifyLatest(t, repo); !errors.Is(err, ErrPolicy) {
			t.Fatalf("bundle above its bound: %v", err)
		}
	})
}

func TestUPF09RootChain(t *testing.T) {
	t.Run("missing-intermediate-generation", func(t *testing.T) {
		f, repo := accepted(t, Server)
		ts2 := generate(t)
		f.lookup["/release/metadata/3.root.json"] = f.buildRoot(t, rootSpec{3, f.roles(f.root, f.target, ts2.key), map[string]int{metadata.ROOT: 1}}, f.root[0])
		f.publishLinks(t, 2, 2, 2, f.targets(t, 2, f.target[0]), f.snapshot, ts2)
		if _, err := repo.Open(t.Context()); !errors.Is(err, &metadata.ErrUnsignedMetadata{}) {
			t.Fatalf("v3 root reached without v2: %v", err)
		}
		if got := storedRootVersion(t, repo); got != 1 {
			t.Fatalf("stored root advanced to %d", got)
		}
	})
	t.Run("generation-served-under-wrong-number", func(t *testing.T) {
		f, repo := accepted(t, Server)
		f.lookup["/release/metadata/2.root.json"] = f.buildRoot(t, rootSpec{3, f.roles(f.root, f.target), map[string]int{metadata.ROOT: 1}}, f.root[0])
		if _, err := repo.Open(t.Context()); !errors.Is(err, &metadata.ErrBadVersionNumber{}) {
			t.Fatalf("root v3 served as generation 2: %v", err)
		}
	})
	t.Run("third-generation-signed-only-by-first", func(t *testing.T) {
		f, repo := accepted(t, Server)
		replacement := generate(t)
		f.lookup["/release/metadata/2.root.json"] = f.buildRoot(t, rootSpec{2, f.roles([]signingKey{f.root[1], replacement}, f.target), map[string]int{metadata.ROOT: 1}}, f.root[1])
		other := generate(t)
		// The removed device f.root[0] and one new key, but no key of generation 2.
		f.lookup["/release/metadata/3.root.json"] = f.buildRoot(t, rootSpec{3, f.roles([]signingKey{f.root[0], other}, f.target), map[string]int{metadata.ROOT: 1}}, f.root[0], other)
		if _, err := repo.Open(t.Context()); !errors.Is(err, &metadata.ErrUnsignedMetadata{}) {
			t.Fatalf("generation 3 without generation 2 quorum: %v", err)
		}
		if got := storedRootVersion(t, repo); got != 2 {
			t.Fatalf("expected the client to stop at generation 2, stored %d", got)
		}
	})
}

// D-058 (amended 2026-12-07): a root has at least two keys and a quorum of at
// least one but below its key count, so one device stays the spare. Every
// rotation is signed to meet both the old and the new root's quorum, so a
// rejection can only come from the policy floor.
func TestUPF09RootPolicy(t *testing.T) {
	for _, scenario := range []struct {
		name      string
		roots     int
		alias     bool // add a second encoding of the first new root key
		threshold map[string]int
		refusal   error // nil: the rotation is accepted
	}{
		{"one-key-threshold-one", 1, false, map[string]int{metadata.ROOT: 1}, ErrPolicy},
		{"two-keys-threshold-two", 2, false, map[string]int{metadata.ROOT: 2}, ErrPolicy},
		// go-tuf refuses a root quorum of zero while verifying the new root,
		// before the policy floor sees it.
		{"two-keys-threshold-zero", 2, false, map[string]int{metadata.ROOT: 0}, &metadata.ErrValue{}},
		{"timestamp-threshold-zero", 2, false, map[string]int{metadata.ROOT: 1, metadata.TIMESTAMP: 0}, ErrPolicy},
		{"targets-threshold-above-keys", 2, false, map[string]int{metadata.ROOT: 1, metadata.TARGETS: 3}, ErrPolicy},
		{"duplicate-root-key-encoding", 1, true, map[string]int{metadata.ROOT: 1}, ErrPolicy},
		{"two-keys-threshold-one", 2, false, map[string]int{metadata.ROOT: 1}, nil},
		{"three-keys-threshold-two", 3, false, map[string]int{metadata.ROOT: 2}, nil},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			f, repo := accepted(t, Server)
			next := []signingKey{generate(t), generate(t), generate(t)}[:scenario.roots]
			roles := f.roles(next, f.target)
			if scenario.alias {
				// Two key IDs for one key material must not pass as a spare device.
				first := next[0].key
				roles[metadata.ROOT] = append(roles[metadata.ROOT], &metadata.Key{Type: first.Type, Scheme: first.Scheme,
					Value: metadata.KeyVal{PublicKey: strings.ToUpper(first.Value.PublicKey)}})
			}
			signers := append([]signingKey{f.root[0]}, next...)
			f.lookup["/release/metadata/2.root.json"] = f.buildRoot(t, rootSpec{2, roles, scenario.threshold}, signers...)
			expectRotation(t, repo, scenario.refusal)
		})
	}
}

// expectRotation opens the repository that serves root generation 2. A nil
// refusal expects the rotation to be stored; otherwise generation 1 stays.
func expectRotation(t *testing.T, repo Repository, refusal error) {
	t.Helper()
	_, err := repo.Open(t.Context())
	want := int64(1)
	switch {
	case refusal == nil && err != nil:
		t.Fatalf("rotation inside the D-058 root policy: %v", err)
	case refusal == nil:
		want = 2
	case !errors.Is(err, refusal):
		t.Fatalf("rotation outside the D-058 role policy: %v; stored generation=%d", err, storedRootVersion(t, repo))
	}
	if got := storedRootVersion(t, repo); got != want {
		t.Fatalf("stored root generation %d, want %d", got, want)
	}
}

// D-058 accepted risk (amended 2026-12-07): with a root quorum of one, a single
// stolen root key signs a root inside the policy floor, and the client takes
// it. This records the risk the user accepted; it is not a defect check.
// Recovery is manual reinstallation (D-058 amendment 2026-12-07).
func TestUPF09StolenRootKeyRotationAccepted(t *testing.T) {
	f, repo := accepted(t, Server)
	attacker := generate(t)
	f.lookup["/release/metadata/2.root.json"] = f.buildRoot(t, rootSpec{2, f.roles([]signingKey{f.root[0], attacker}, f.target),
		map[string]int{metadata.ROOT: 1}}, f.root[0])
	expectRotation(t, repo, nil)
}

func TestUPF09KeyReuse(t *testing.T) {
	t.Run("same-encoding", func(t *testing.T) {
		f, repo := accepted(t, Server)
		f.lookup["/release/metadata/2.root.json"] = f.buildRoot(t, rootSpec{2, f.roles(f.root, f.target, f.target[0].key), map[string]int{metadata.ROOT: 1}}, f.root[0])
		if _, err := repo.Open(t.Context()); !errors.Is(err, ErrPolicy) {
			t.Fatalf("root reusing the targets key for timestamp: %v", err)
		}
	})
	t.Run("uppercase-hex-encoding", func(t *testing.T) {
		f, repo := accepted(t, Server)
		alias := &metadata.Key{Type: f.target[0].key.Type, Scheme: f.target[0].key.Scheme,
			Value: metadata.KeyVal{PublicKey: strings.ToUpper(f.target[0].key.Value.PublicKey)}}
		f.lookup["/release/metadata/2.root.json"] = f.buildRoot(t, rootSpec{2, f.roles(f.root, f.target, alias), map[string]int{metadata.ROOT: 1}}, f.root[0])
		// The timestamp is signed by the offline targets device key under the alias key ID.
		targets := f.targets(t, 2, f.target[0])
		snapshot := metadata.Snapshot(f.expiry)
		snapshot.Signed.Version = 2
		snapshot.Signed.Meta["targets.json"] = link(2, targets)
		snapRaw := signed(t, snapshot, f.snapshot)
		ts := metadata.Timestamp(f.expiry)
		ts.Signed.Version = 2
		ts.Signed.Meta["snapshot.json"] = link(2, snapRaw)
		if _, err := ts.Sign(f.target[0].signer); err != nil {
			t.Fatal(err)
		}
		aliasID, err := alias.ID()
		if err != nil {
			t.Fatal(err)
		}
		ts.Signatures[0].KeyID = aliasID
		tsRaw, err := ts.ToBytes(false)
		if err != nil {
			t.Fatal(err)
		}
		f.lookup["/release/metadata/timestamp.json"] = tsRaw
		f.lookup["/release/metadata/snapshot.json"] = snapRaw
		f.lookup["/release/metadata/targets.json"] = targets
		if _, err := repo.Open(t.Context()); !errors.Is(err, ErrPolicy) {
			t.Fatalf("root v2 reusing the targets key as timestamp under an alias: %v; stored generation=%d", err, storedRootVersion(t, repo))
		}
	})
}

func TestUPF09ReleaseFloor(t *testing.T) {
	f, repo := accepted(t, Server)
	keyless := errors.New("no keyless signature")
	repo.signature = func(context.Context, string, string) error { return keyless }
	if _, err := verifyLatest(t, repo); !errors.Is(err, keyless) {
		t.Fatalf("keyless failure: %v", err)
	}
	stale := f
	stale.release.Version = "v1.0.0"
	stale.publish(t, 2, stale.targets(t, 2, f.target[0]))
	if view, err := repo.Open(t.Context()); err != nil || view.Regression() != nil {
		t.Fatalf("a release without keyless verification moved the floor: %v", err)
	}
	repo.signature = acceptSignature
	f.publish(t, 3, f.targets(t, 3, f.target[0]))
	if _, err := verifyLatest(t, repo); err != nil {
		t.Fatal(err)
	}
	stale.publish(t, 4, stale.targets(t, 4, f.target[0]))
	calls := 0
	repo.signature = func(context.Context, string, string) error { calls++; return nil }
	view, err := repo.Open(t.Context())
	if err != nil || !errors.Is(view.Regression(), ErrRegressed) {
		t.Fatalf("older signed release: %v, %v", err, view.Regression())
	}
	if _, err := view.Download(t.Context(), "v1.0.0", nil); !errors.Is(err, ErrRegressed) || calls != 0 {
		t.Fatalf("regressed latest reached verification: %v, %d", err, calls)
	}
	lowered := f
	lowered.release.Version, lowered.release.MinSafeVersion = "v1.2.0", "v0.9.0"
	lowered.publish(t, 5, lowered.targets(t, 5, f.target[0]))
	if view, err := repo.Open(t.Context()); err != nil || !errors.Is(view.Regression(), ErrRegressed) {
		t.Fatalf("newer release with a lower minimum: %v", err)
	}
	f.publish(t, 6, f.targets(t, 6, f.target[0]))
	targets, err := metadata.Targets().FromBytes(f.targets(t, 7, f.target[0]))
	if err != nil {
		t.Fatal(err)
	}
	targets.Signatures = nil
	prefix := path.Join(f.release.Channel, f.release.OS, f.release.Arch, f.release.Component)
	for _, name := range []string{"latest", f.release.Version} {
		targets.Signed.Targets[path.Join(prefix, name)].Hashes = digestFor([]byte("different version bytes"))
	}
	f.publish(t, 7, signed(t, targets, f.target[0]))
	if view, err := repo.Open(t.Context()); err != nil || !errors.Is(view.Regression(), ErrRegressed) {
		t.Fatalf("existing release version with a different digest: %v", err)
	}
	var notice strings.Builder
	if err := ResetFloor(repo.policy.StateDir, &notice); err != nil || !strings.HasPrefix(notice.String(), "release floor reset by root") {
		t.Fatalf("operator reset: %v %q", err, notice.String())
	}
	if view, err := repo.Open(t.Context()); err != nil || view.Regression() != nil {
		t.Fatalf("operator reset kept the floor: %v", err)
	}
}

// D-058 rotation after a lost key (amended 2026-12-07): device 0 is lost, and
// the spare's root key alone signs a root that replaces device 0's keys. A
// floor that only the removed targets key signed is dropped, even if keyless
// also passed. With a root quorum of one this is not compromise recovery: a
// stolen device carries its root key too, and that case is manual
// reinstallation.
func TestUPF09KeyRecoveryReleasesFloor(t *testing.T) {
	f, repo := accepted(t, Server)
	attacker := f
	attacker.release.Version = "v" + strings.Repeat("9", 95) + ".9.9"
	attacker.release.MinSafeVersion = attacker.release.Version
	attacker.publish(t, 2, attacker.targets(t, 2, f.target[0]))
	if _, err := verifyLatest(t, repo); err != nil {
		t.Fatalf("poisoned release signed by targets device 0 with keyless: %v", err)
	}
	fixed := f
	fixed.release.Version = "v1.2.0"
	fixed.publish(t, 3, fixed.targets(t, 3, f.target[1]))
	if view, err := repo.Open(t.Context()); err != nil || !errors.Is(view.Regression(), ErrRegressed) {
		t.Fatalf("the poisoned floor must hold while device 0 is trusted: %v", err)
	}
	replacement, newTarget := generate(t), generate(t)
	f.lookup["/release/metadata/2.root.json"] = f.buildRoot(t, rootSpec{2, f.roles([]signingKey{f.root[1], replacement},
		[]signingKey{f.target[1], newTarget}), map[string]int{metadata.ROOT: 1}}, f.root[1])
	fixed.publish(t, 4, fixed.targets(t, 4, f.target[1]))
	var notice strings.Builder
	repo.notice = &notice
	view, err := verifyLatest(t, repo)
	if want := "release floor " + attacker.release.Version + " dropped: root version 2 "; !strings.HasPrefix(notice.String(), want) {
		t.Errorf("dropping the floor left no diagnostic: %q", notice.String())
	}
	if err != nil {
		floor, _ := os.ReadFile(filepath.Join(repo.policy.StateDir, floorFile))
		t.Fatalf("legitimate v1.2.0 rejected after the D-058 lost-key rotation: %v; %s", err, floor)
	}
	if got := storedRootVersion(t, repo); got != 2 || view.floor != nil || view.observed.Root != 2 {
		t.Fatalf("unexpected recovery state: root %d floor %+v", got, view.floor)
	}
	if view, err := repo.Open(t.Context()); err != nil || view.floor == nil || view.floor.Release.Version != "v1.2.0" {
		t.Fatalf("the recovered release did not become the floor: %v", err)
	}
}

// R6DRO-009 (A37): while the signed latest regresses, a revert target still
// meets the minimum safe version of the last fully verified release, within
// the compatibility window and the prior digest that the caller pins. A D-058
// lost-key rotation that removes the floor's targets key lowers it again.
func TestUPF09RegressionKeepsMinimumSafeVersion(t *testing.T) {
	f, repo := accepted(t, Server)
	prior, oldest := f.release, f.release
	oldest.Version = "v1.0.0"
	verified := f
	verified.release.Version, verified.release.MinSafeVersion = "v1.2.0", "v1.1.0"
	payload := map[string]string{"latest": "candidate", "v1.2.0": "candidate", "v1.2.0.sigstore.json": "bundle", "v1.1.0": "prior", "v1.0.0": "oldest"}
	verified.publish(t, 2, verified.describedTargets(t, 2, map[string]Release{"v1.1.0": prior, "v1.0.0": oldest}, payload, f.target[0]))
	if _, err := verifyLatest(t, repo); err != nil {
		t.Fatal(err)
	}
	// The targets signer lowers both the latest release and its minimum safe version.
	regressed := map[string]string{"latest": "prior", "v1.1.0": "prior", "v1.1.0.sigstore.json": "bundle", "v1.0.0": "oldest"}
	f.publish(t, 3, f.describedTargets(t, 3, map[string]Release{"v1.0.0": oldest}, regressed, f.target[0]))
	view, err := repo.Open(t.Context())
	if err != nil || !errors.Is(view.Regression(), ErrRegressed) || !view.CanRevert() {
		t.Fatalf("regressed latest: %v, %v", err, view.Regression())
	}
	if _, err := view.Digest("v1.0.0"); !errors.Is(err, ErrRegressed) || !strings.Contains(err.Error(), "v1.1.0 of verified v1.2.0") {
		t.Fatalf("revert target below the verified minimum safe version: %v", err)
	}
	calls := 0
	repo.signature = func(context.Context, string, string) error { calls++; return nil }
	if _, err := view.Download(t.Context(), "v1.0.0", nil); !errors.Is(err, ErrRegressed) || calls != 0 {
		t.Fatalf("download below the verified minimum safe version: %v (keyless calls %d)", err, calls)
	}
	if digest, err := view.Digest("v1.1.0"); err != nil || digest != sha256.Sum256([]byte("prior")) {
		t.Fatalf("revert target at the verified minimum safe version: %v", err)
	}

	replacement, newTarget := generate(t), generate(t)
	f.lookup["/release/metadata/2.root.json"] = f.buildRoot(t, rootSpec{2, f.roles([]signingKey{f.root[1], replacement},
		[]signingKey{f.target[1], newTarget}), map[string]int{metadata.ROOT: 1}}, f.root[1])
	f.publish(t, 4, f.describedTargets(t, 4, map[string]Release{"v1.0.0": oldest}, regressed, f.target[1]))
	var notice strings.Builder
	repo.notice = &notice
	view, err = repo.Open(t.Context())
	if err != nil || view.Regression() != nil || !strings.HasPrefix(notice.String(), "release floor v1.2.0 dropped") {
		t.Fatalf("lost-key rotation: %v %q", err, notice.String())
	}
	if _, err := view.Digest("v1.0.0"); err != nil {
		t.Fatalf("revert after the lost-key rotation dropped the floor: %v", err)
	}
}

// A release signed only by a targets key that a later root removes, without
// keyless signing, never becomes the floor, so the rotation needs no local
// action.
func TestUPF09UnverifiedReleaseLeavesFloor(t *testing.T) {
	f, repo := accepted(t, Server)
	calls := 0
	repo.signature = func(context.Context, string, string) error { calls++; return errors.New("no keyless signature exists") }
	attacker := f
	attacker.release.Version = "v" + strings.Repeat("9", 95) + ".9.9"
	attacker.release.MinSafeVersion = attacker.release.Version
	attacker.publish(t, 2, attacker.targets(t, 2, f.target[0]))
	if _, err := repo.Open(t.Context()); err != nil {
		t.Fatal(err)
	}
	replacement, newTarget := generate(t), generate(t)
	f.lookup["/release/metadata/2.root.json"] = f.buildRoot(t, rootSpec{2, f.roles([]signingKey{f.root[1], replacement},
		[]signingKey{f.target[1], newTarget}), map[string]int{metadata.ROOT: 1}}, f.root[1])
	fixed := f
	fixed.release.Version = "v1.2.0"
	fixed.publish(t, 3, fixed.targets(t, 3, f.target[1]))
	repo.signature = acceptSignature
	if _, err := verifyLatest(t, repo); err != nil || calls != 0 {
		t.Fatalf("legitimate v1.2.0 after the lost-key rotation: %v (keyless calls %d)", err, calls)
	}
}

// The cache belongs to one root anchor, channel and component (R6DRO-008).
// A mirror URL keeps the trusted root and the floor; another channel starts
// from the anchor again and says so instead of reusing the old floor.
func TestUPF09RepositoryBinding(t *testing.T) {
	f, repo := accepted(t, Server)
	var notice strings.Builder
	repo.notice = &notice
	if _, err := verifyLatest(t, repo); err != nil {
		t.Fatal(err)
	}
	stale := f
	stale.release.Version = "v1.0.0"
	stale.publish(t, 2, stale.targets(t, 2, f.target[0]))
	mirror := repo
	mirror.policy.Repository = "https://mirror.example.net/release"
	if view, err := mirror.Open(t.Context()); err != nil || !errors.Is(view.Regression(), ErrRegressed) || notice.Len() != 0 {
		t.Fatalf("a mirror URL must keep the floor: %v %q", err, notice.String())
	}
	beta := repo
	beta.policy.Channel = "beta"
	if _, err := beta.Open(t.Context()); !errors.Is(err, ErrPolicy) {
		t.Fatalf("no beta release is published: %v", err)
	}
	if view, err := repo.Open(t.Context()); err != nil || view.floor != nil || view.Regression() != nil {
		t.Fatalf("state of another binding was reused: %v", err)
	}
	if got := strings.Count(notice.String(), "release cache rebound: "); got != 2 {
		t.Fatalf("rebinding left %d diagnostics: %q", got, notice.String())
	}
}

func TestUPF09RootAnchor(t *testing.T) {
	f := newFixture(t, Server)
	f.publish(t, 1, f.targets(t, 1, f.target[0]))
	repo := f.repository(t, acceptSignature)
	for _, mutate := range []func(*Config){
		func(c *Config) { c.RootSHA256 = strings.Repeat("0", 64) },
		func(c *Config) { c.RootFile = "relative-root.json" },
		func(c *Config) { c.Channel = "edge" },
		func(c *Config) { c.Component = "codename" },
	} {
		changed := repo
		mutate(&changed.policy)
		if _, err := changed.Open(t.Context()); !errors.Is(err, ErrPolicy) {
			t.Fatalf("untrusted anchor %+v: %v", changed.policy, err)
		}
	}
}

func TestUPF09ViewBounds(t *testing.T) {
	f, repo := accepted(t, Server)
	prior := f.release
	prior.Version = "v1.0.0"
	payload := map[string]string{"latest": "candidate", "v1.1.0": "candidate", "v1.1.0.sigstore.json": "bundle", "v1.0.0": "prior"}
	var view *View
	for generation, step := range []struct {
		minimum, priorMinimum string
		want                  error
	}{{"v1.0.0", "v1.0.0", nil}, {"v1.1.0", "v1.0.0", ErrPolicy}, {"v1.0.0", "v1.0.1", ErrPolicy}} {
		raised, described := f, prior
		raised.release.MinSafeVersion, described.MinSafeVersion = step.minimum, step.priorMinimum
		version := int64(generation + 2)
		raised.publish(t, version, raised.describedTargets(t, version, map[string]Release{prior.Version: described}, payload, f.target[0]))
		var err error
		if view, err = repo.Open(t.Context()); err != nil {
			t.Fatal(err)
		}
		if _, err := view.Digest(prior.Version); !errors.Is(err, step.want) {
			t.Fatalf("signed %s with its own minimum %s under the latest minimum %s: %v", prior.Version, step.priorMinimum, step.minimum, err)
		}
	}
	if _, err := view.Digest("v1.2.0"); !errors.Is(err, ErrPolicy) {
		t.Fatalf("version above latest: %v", err)
	}
	if !view.CanRevert() {
		t.Fatal("revert unavailable inside the compatibility window")
	}
	closed := f
	closed.release.CompatibleUntil = time.Now().Add(-time.Minute)
	closed.release.PublishedAt = closed.release.CompatibleUntil.Add(-time.Hour)
	closed.release.ObservedSince = closed.release.PublishedAt.Add(-48 * time.Hour)
	closed.publish(t, 5, closed.targets(t, 5, f.target[0]))
	if view, err := repo.Open(t.Context()); err != nil || view.CanRevert() {
		t.Fatalf("revert allowed after the compatibility window: %v", err)
	}
	view.expiresAt = time.Now()
	if _, err := view.Digest(f.release.Version); !errors.Is(err, ErrPolicy) {
		t.Fatalf("expired view: %v", err)
	}
}

func TestUPF09TransportLimitsAndFailures(t *testing.T) {
	f := newFixture(t, Server)
	f.publish(t, 1, f.targets(t, 1, f.target[0]))
	repo := f.repository(t, acceptSignature)
	var mu sync.Mutex
	limits := map[string]int64{}
	repo.transport = func(ctx context.Context, raw string, limit int64) (int, []byte, error) {
		mu.Lock()
		limits[strings.TrimPrefix(raw, "https://updates.example.net")] = limit
		mu.Unlock()
		status, data, err := f.lookup.GetRelease(ctx, raw, limit)
		if strings.HasSuffix(raw, "/timestamp.json") {
			data = append(data, make([]byte, 64<<20)...)
		}
		return status, data, err
	}
	if _, err := repo.Open(t.Context()); !errors.Is(err, ErrPolicy) || Unavailable(err) {
		t.Fatalf("oversized timestamp: %v", err)
	}
	if limits["/release/metadata/timestamp.json"] != 16384 || limits["/release/metadata/2.root.json"] != 512000 {
		t.Fatalf("unexpected metadata bounds: %v", limits)
	}
	down := errors.New("connection refused")
	repo.transport = func(context.Context, string, int64) (int, []byte, error) { return 0, nil, down }
	if _, err := repo.Open(t.Context()); !Unavailable(err) || !errors.Is(err, down) {
		t.Fatalf("transport failure classified as verification: %v", err)
	}
	repo.transport = func(context.Context, string, int64) (int, []byte, error) { return 503, nil, nil }
	if _, err := repo.Open(t.Context()); !Unavailable(err) {
		t.Fatalf("HTTP failure classified as verification: %v", err)
	}
}

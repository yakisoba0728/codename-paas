//go:build linux

package update

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

type signingKey struct {
	key    *metadata.Key
	signer signature.Signer
}

func generate(t *testing.T) signingKey {
	t.Helper()
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := metadata.KeyFromPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := signature.LoadSigner(private, crypto.Hash(0))
	if err != nil {
		t.Fatal(err)
	}
	return signingKey{key, signer}
}

func signed[T metadata.Roles](t *testing.T, document *metadata.Metadata[T], keys ...signingKey) []byte {
	t.Helper()
	for _, key := range keys {
		if _, err := document.Sign(key.signer); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := document.ToBytes(false)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

type fixture struct {
	lookup              fileLookup
	expiry              time.Time
	root, target        []signingKey
	snapshot, timestamp signingKey
	release             Release
}

type fileLookup map[string][]byte

func (f fileLookup) GetRelease(_ context.Context, raw string, _ int64) (int, []byte, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return 0, nil, err
	}
	data, ok := f[u.Path]
	if !ok {
		return 404, nil, nil
	}
	return 200, data, nil
}

func newFixture(t *testing.T, component string) fixture {
	t.Helper()
	now := time.Now().UTC()
	return fixture{
		lookup: make(fileLookup), expiry: now.Add(time.Hour),
		root:     []signingKey{generate(t), generate(t), generate(t)},
		target:   []signingKey{generate(t), generate(t), generate(t)},
		snapshot: generate(t), timestamp: generate(t),
		release: Release{"v1.1.0", "v1.0.0", "stable", component, runtime.GOOS, runtime.GOARCH, now.Add(-72 * time.Hour), now.Add(-120 * time.Hour), now.Add(24 * time.Hour)},
	}
}

func (f fixture) rootDoc(t *testing.T, version int64, root, targets []signingKey, signers ...signingKey) []byte {
	t.Helper()
	doc := metadata.Root(f.expiry)
	doc.Signed.Version = version
	doc.Signed.ConsistentSnapshot = false
	doc.Signed.Roles[metadata.ROOT].Threshold = 2
	for role, keys := range map[string][]signingKey{
		metadata.ROOT: root, metadata.TARGETS: targets,
		metadata.SNAPSHOT: {f.snapshot}, metadata.TIMESTAMP: {f.timestamp},
	} {
		for _, key := range keys {
			if err := doc.Signed.AddKey(key.key, role); err != nil {
				t.Fatal(err)
			}
		}
	}
	return signed(t, doc, signers...)
}

func digestFor(raw []byte) metadata.Hashes {
	sum := sha256.Sum256(raw)
	return metadata.Hashes{"sha256": sum[:]}
}

func link(version int64, raw []byte) *metadata.MetaFiles {
	return &metadata.MetaFiles{Version: version, Length: int64(len(raw)), Hashes: digestFor(raw)}
}

func (f fixture) targets(t *testing.T, version int64, signers ...signingKey) []byte {
	t.Helper()
	doc := metadata.Targets(f.expiry)
	doc.Signed.Version = version
	custom, err := json.Marshal(f.release)
	if err != nil {
		t.Fatal(err)
	}
	prefix := path.Join(f.release.Channel, f.release.OS, f.release.Arch, f.release.Component)
	for suffix, data := range map[string]string{"latest": "candidate", f.release.Version: "candidate", f.release.Version + ".sigstore.json": "bundle"} {
		name := path.Join(prefix, suffix)
		doc.Signed.Targets[name] = &metadata.TargetFiles{Path: name, Length: int64(len(data)), Hashes: digestFor([]byte(data)), Custom: new(json.RawMessage(custom))}
		f.lookup["/release/targets/"+name] = []byte(data)
	}
	return signed(t, doc, signers...)
}

func (f fixture) publish(t *testing.T, version int64, targets []byte) {
	t.Helper()
	snapshot := metadata.Snapshot(f.expiry)
	snapshot.Signed.Version = version
	snapshot.Signed.Meta["targets.json"] = link(version, targets)
	raw := signed(t, snapshot, f.snapshot)
	ts := metadata.Timestamp(f.expiry)
	ts.Signed.Version = version
	ts.Signed.Meta["snapshot.json"] = link(version, raw)
	f.lookup["/release/metadata/timestamp.json"] = signed(t, ts, f.timestamp)
	f.lookup["/release/metadata/snapshot.json"] = raw
	f.lookup["/release/metadata/targets.json"] = targets
}

func (f fixture) repository(t *testing.T, verifier SignatureVerifier) Repository {
	t.Helper()
	root := f.rootDoc(t, 1, f.root, f.target, f.root[:2]...)
	dir := privateDir(t)
	state := filepath.Join(dir, "state")
	unlock, err := Lock(state)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(unlock)
	anchor := filepath.Join(dir, "initial-root.json")
	if err := WriteFile(anchor, root, 0644); err != nil {
		t.Fatal(err)
	}
	return Repository{Config{
		Repository: "https://updates.example.net/release", RootFile: anchor,
		RootSHA256: hex.EncodeToString(digestFor(root)["sha256"]), Channel: "stable",
		Component: f.release.Component, StateDir: state,
	}, f.lookup.GetRelease, verifier}
}

func acceptSignature(context.Context, string, string) error { return nil }

func TestUPF09RootRotationQuorums(t *testing.T) {
	for _, scenario := range []string{"lost-key", "old-quorum-only", "new-quorum-only", "one-signature", "removed-targets-key", "keyless-only"} {
		t.Run(scenario, func(t *testing.T) {
			f := newFixture(t, Server)
			replacement := generate(t)
			nextRoots := []signingKey{f.root[1], f.root[2], replacement}
			nextTargets := []signingKey{f.target[1], f.target[2], generate(t)}
			rootSignatures := f.root[1:]
			targetSignatures := nextTargets[:1]
			switch scenario {
			case "old-quorum-only":
				rootSignatures = f.root[:2]
			case "new-quorum-only":
				rootSignatures = []signingKey{f.root[1], replacement}
			case "one-signature":
				rootSignatures = f.root[1:2]
			case "removed-targets-key":
				targetSignatures = f.target[:1]
			case "keyless-only":
				targetSignatures = nil
			}
			f.lookup["/release/metadata/2.root.json"] = f.rootDoc(t, 2, nextRoots, nextTargets, rootSignatures...)
			f.publish(t, 2, f.targets(t, 2, targetSignatures...))
			repo := f.repository(t, acceptSignature)
			view, err := repo.Open(t.Context())
			if scenario != "lost-key" {
				if err == nil {
					t.Fatal("untrusted release accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := view.Download(t.Context(), f.release.Version, nil); err != nil {
				t.Fatal(err)
			}
			delete(f.lookup, "/release/metadata/2.root.json")
			if _, err := repo.Open(t.Context()); err != nil {
				t.Fatal("rotation was not persisted", err)
			}
		})
	}
}

func TestUPF09PinsAndSignatures(t *testing.T) {
	f := newFixture(t, Agent)
	signedTargets := f.targets(t, 1, f.target[0])
	f.publish(t, 1, signedTargets)
	keylessDenied := errors.New("keyless policy mismatch")
	calls := 0
	repo := f.repository(t, func(context.Context, string, string) error {
		calls++
		return keylessDenied
	})
	view, err := repo.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	pin := Pin{f.release.Version, digestFor([]byte("candidate"))["sha256"], digestFor(signedTargets)["sha256"]}
	if _, err := view.Download(t.Context(), f.release.Version, &pin); !errors.Is(err, keylessDenied) {
		t.Fatalf("valid pins must reach keyless verification: %v", err)
	}
	binary := pin.BinarySHA256
	pin.BinarySHA256 = digestFor([]byte("spoofed"))["sha256"]
	if _, err := view.Download(t.Context(), f.release.Version, &pin); !errors.Is(err, ErrPolicy) {
		t.Fatalf("incorrect binary pin: %v", err)
	}
	pin.BinarySHA256, pin.TargetsSHA256 = binary, pin.BinarySHA256
	if _, err := view.Download(t.Context(), f.release.Version, &pin); !errors.Is(err, ErrPolicy) {
		t.Fatalf("incorrect metadata pin: %v", err)
	}
	name, _ := url.JoinPath("/release/targets", view.prefix, f.release.Version)
	f.lookup[name] = []byte("modified!")
	if _, err := view.Download(t.Context(), f.release.Version, nil); err == nil || calls != 1 {
		t.Fatalf("modified artifact reached keyless verification: %v, %d", err, calls)
	}
}

func TestMetadataRollbackAndFreeze(t *testing.T) {
	for _, scenario := range []string{"version", "expired-root", "expired-timestamp", "expired-snapshot", "expired-targets", "snapshot-digest"} {
		t.Run(scenario, func(t *testing.T) {
			f := newFixture(t, Server)
			repo := f.repository(t, acceptSignature)
			f.publish(t, 2, f.targets(t, 2, f.target[0]))
			if _, err := repo.Open(t.Context()); err != nil {
				t.Fatal(err)
			}
			expired := f
			expired.expiry = time.Now().Add(-time.Second)
			switch scenario {
			case "version":
				ts := metadata.Timestamp(f.expiry)
				ts.Signed.Version = 1
				ts.Signed.Meta["snapshot.json"] = link(2, f.lookup["/release/metadata/snapshot.json"])
				f.lookup["/release/metadata/timestamp.json"] = signed(t, ts, f.timestamp)
			case "expired-root":
				f.lookup["/release/metadata/2.root.json"] = expired.rootDoc(t, 2, f.root, f.target, f.root[:2]...)
			case "expired-timestamp":
				f.publish(t, 3, f.targets(t, 3, f.target[0]))
				ts := metadata.Timestamp(expired.expiry)
				ts.Signed.Version = 3
				ts.Signed.Meta["snapshot.json"] = link(3, f.lookup["/release/metadata/snapshot.json"])
				f.lookup["/release/metadata/timestamp.json"] = signed(t, ts, f.timestamp)
			case "expired-snapshot":
				expired.publish(t, 3, f.targets(t, 3, f.target[0]))
				raw := f.lookup["/release/metadata/snapshot.json"]
				ts := metadata.Timestamp(f.expiry)
				ts.Signed.Version = 3
				ts.Signed.Meta["snapshot.json"] = link(3, raw)
				f.lookup["/release/metadata/timestamp.json"] = signed(t, ts, f.timestamp)
			case "expired-targets":
				f.publish(t, 3, expired.targets(t, 3, f.target[0]))
			case "snapshot-digest":
				ts := metadata.Timestamp(f.expiry)
				ts.Signed.Version = 3
				ts.Signed.Meta["snapshot.json"] = link(2, []byte("different digest"))
				f.lookup["/release/metadata/timestamp.json"] = signed(t, ts, f.timestamp)
			}
			if _, err := repo.Open(t.Context()); err == nil {
				t.Fatal("invalid metadata accepted")
			}
		})
	}
}

func TestUPF10CandidateObservation(t *testing.T) {
	f := newFixture(t, Server)
	f.release.ObservedSince = f.release.PublishedAt.Add(-48*time.Hour + time.Nanosecond)
	f.publish(t, 1, f.targets(t, 1, f.target[0]))
	repo := f.repository(t, acceptSignature)
	if _, err := repo.Open(t.Context()); !errors.Is(err, ErrPolicy) {
		t.Fatalf("candidate without 48 hours of prepublication observation: %v", err)
	}
	f.release.ObservedSince = f.release.ObservedSince.Add(-time.Nanosecond)
	f.publish(t, 2, f.targets(t, 2, f.target[0]))
	if _, err := repo.Open(t.Context()); err != nil {
		t.Fatalf("candidate was rejected after 48 hours of observation: %v", err)
	}
}

func TestReleaseFloorRejectsNewSignedVersionRollbackAndDigestReuse(t *testing.T) {
	f := newFixture(t, Server)
	f.publish(t, 1, f.targets(t, 1, f.target[0]))
	repo := f.repository(t, acceptSignature)
	if _, err := repo.Open(t.Context()); err != nil {
		t.Fatal(err)
	}
	stale := f
	stale.release.Version = "v1.0.0"
	stale.publish(t, 2, stale.targets(t, 2, stale.target[0]))
	if _, err := repo.Open(t.Context()); !errors.Is(err, ErrPolicy) {
		t.Fatalf("new metadata accepted an older release: %v", err)
	}
	targets, err := metadata.Targets().FromBytes(f.targets(t, 3, f.target[0]))
	if err != nil {
		t.Fatal(err)
	}
	targets.Signatures = nil
	prefix := path.Join(f.release.Channel, f.release.OS, f.release.Arch, f.release.Component)
	for _, name := range []string{"latest", f.release.Version} {
		target := targets.Signed.Targets[path.Join(prefix, name)]
		target.Hashes = digestFor([]byte("different version bytes"))
	}
	f.publish(t, 3, signed(t, targets, f.target[0]))
	if _, err := repo.Open(t.Context()); !errors.Is(err, ErrPolicy) {
		t.Fatalf("existing release version accepted a different digest: %v", err)
	}
}

// NewSignedTransitionFixture builds successive signed snapshots in one
// repository so an upgrade can reuse the persistent trust state.
func NewSignedTransitionFixture(t *testing.T) (Repository, func(bool)) {
	t.Helper()
	f := newFixture(t, Server)
	candidate := f.release
	prior := candidate
	prior.Version = candidate.MinSafeVersion
	prior.PublishedAt = prior.PublishedAt.Add(-24 * time.Hour)
	prior.ObservedSince = prior.ObservedSince.Add(-24 * time.Hour)
	key, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	verifier := func(_ context.Context, artifact, bundle string) error {
		raw, err := ReadFile(artifact, maxArtifact)
		if err != nil {
			return err
		}
		signature, err := ReadFile(bundle, ed25519.SignatureSize)
		if err != nil || !ed25519.Verify(key, raw, signature) {
			return errors.New("fixture artifact signature mismatch")
		}
		return nil
	}
	repo := f.repository(t, verifier)
	priorArtifact, nextArtifact := signedTransitionArtifacts(t, prior.Version, candidate.Version)
	return repo, func(upgrade bool) {
		t.Helper()
		doc := metadata.Targets(f.expiry)
		doc.Signed.Version = 1
		latest := prior
		if upgrade {
			doc.Signed.Version = 2
			latest = candidate
		}
		prefix := path.Join(latest.Channel, latest.OS, latest.Arch, latest.Component)
		add := func(name string, release Release, data []byte) {
			custom, err := json.Marshal(release)
			if err != nil {
				t.Fatal(err)
			}
			name = path.Join(prefix, name)
			doc.Signed.Targets[name] = &metadata.TargetFiles{Path: name, Length: int64(len(data)),
				Hashes: digestFor(data), Custom: new(json.RawMessage(custom))}
			f.lookup["/release/targets/"+name] = data
		}
		add(prior.Version, prior, priorArtifact)
		add(prior.Version+".sigstore.json", prior, ed25519.Sign(private, priorArtifact))
		latestArtifact := priorArtifact
		if upgrade {
			add(latest.Version, latest, nextArtifact)
			add(latest.Version+".sigstore.json", latest, ed25519.Sign(private, nextArtifact))
			latestArtifact = nextArtifact
		}
		add("latest", latest, latestArtifact)
		f.publish(t, doc.Signed.Version, signed(t, doc, f.target...))
	}
}

func signedTransitionArtifacts(t *testing.T, prior, candidate string) ([]byte, []byte) {
	t.Helper()
	priorPath, candidatePath := os.Getenv("CN_PERF_SIGNED_PRIOR"), os.Getenv("CN_PERF_SIGNED_CANDIDATE")
	if priorPath == "" && candidatePath == "" {
		return []byte("upgrade artifact " + prior), []byte("upgrade artifact " + candidate)
	}
	first, err := ReadFile(priorPath, maxArtifact)
	if err != nil {
		t.Fatal(err)
	}
	second, err := ReadFile(candidatePath, maxArtifact)
	if err != nil {
		t.Fatal(err)
	}
	before, after := sha256.Sum256(first), sha256.Sum256(second)
	if before == after {
		t.Fatal("prior and candidate release digests must differ")
	}
	t.Logf("PERF_SIGNED_ARTIFACTS prior_sha256=%x candidate_sha256=%x", before, after)
	return first, second
}

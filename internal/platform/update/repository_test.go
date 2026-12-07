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
	"io"
	"net/url"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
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
		root:     []signingKey{generate(t), generate(t)},
		target:   []signingKey{generate(t), generate(t)},
		snapshot: generate(t), timestamp: generate(t),
		release: Release{Version: "v1.1.0", MinSafeVersion: "v1.0.0", Channel: "stable", Component: component, OS: runtime.GOOS, Arch: runtime.GOARCH,
			PublishedAt: now.Add(-72 * time.Hour), ObservedSince: now.Add(-120 * time.Hour), CompatibleUntil: now.Add(24 * time.Hour)},
	}
}

func (f fixture) rootDoc(t *testing.T, version int64, root, targets []signingKey, signers ...signingKey) []byte {
	t.Helper()
	doc := metadata.Root(f.expiry)
	doc.Signed.Version = version
	doc.Signed.ConsistentSnapshot = false
	doc.Signed.Roles[metadata.ROOT].Threshold = 1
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
	root := f.rootDoc(t, 1, f.root, f.target, f.root[0])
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
	}, f.lookup.GetRelease, verifier, io.Discard}
}

func acceptSignature(context.Context, string, string) error { return nil }

// D-058 (amended 2026-12-07): device A is lost, the spare B signs a root that
// replaces A with the new device C. Old root {A, B} and new root {B, C} both
// have a quorum of one.
func TestUPF09RootRotationQuorums(t *testing.T) {
	for _, scenario := range []string{"lost-key", "old-quorum-only", "new-quorum-only", "removed-targets-key", "keyless-only"} {
		t.Run(scenario, func(t *testing.T) {
			f := newFixture(t, Server)
			replacement := generate(t)
			nextRoots := []signingKey{f.root[1], replacement}
			nextTargets := []signingKey{f.target[1], generate(t)}
			rootSignatures := f.root[1:2]
			targetSignatures := nextTargets[:1]
			switch scenario {
			case "old-quorum-only":
				// Only the removed key A: meets the old root but not the new one.
				rootSignatures = f.root[:1]
			case "new-quorum-only":
				// Only the new device C: meets the new root but not the old one.
				rootSignatures = []signingKey{replacement}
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
				if !errors.Is(err, &metadata.ErrUnsignedMetadata{}) {
					t.Fatalf("untrusted release: %v", err)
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

// UP-F-07: a recall travels in the signed release description, and a
// malformed one rejects the whole metadata.
func TestUPF07SignedRecall(t *testing.T) {
	for name, scenario := range map[string]struct {
		recalled bool
		reason   string
		valid    bool
	}{
		"recalled":                {true, "expand loses data", true},
		"recalled-without-reason": {true, "", true},
		"longest-reason":          {true, strings.Repeat("가", maxRecallReason), true},
		"reason-without-recall":   {false, "stale", false},
		"control-character":       {true, "line\nbreak", false},
		"too-long":                {true, strings.Repeat("가", maxRecallReason+1), false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, Server)
			f.release.Recalled, f.release.RecallReason = scenario.recalled, scenario.reason
			f.publish(t, 1, f.targets(t, 1, f.target[0]))
			view, err := f.repository(t, acceptSignature).Open(t.Context())
			if !scenario.valid {
				if !errors.Is(err, ErrPolicy) {
					t.Fatalf("malformed recall: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			recall := view.Latest().Recall()
			if !errors.Is(recall, ErrRecalled) || !strings.Contains(recall.Error(), strconv.Quote(scenario.reason)) {
				t.Fatalf("recall diagnostic: %v", recall)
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
	if _, err := view.Download(t.Context(), f.release.Version, nil); !errors.Is(err, &metadata.ErrLengthOrHashMismatch{}) || calls != 1 {
		t.Fatalf("modified artifact reached keyless verification: %v, %d", err, calls)
	}
}

func TestMetadataRollbackAndFreeze(t *testing.T) {
	outdated := &metadata.ErrExpiredMetadata{}
	for scenario, refusal := range map[string]error{"version": &metadata.ErrBadVersionNumber{}, "expired-root": outdated, "expired-timestamp": outdated,
		"expired-snapshot": outdated, "expired-targets": outdated, "snapshot-digest": &metadata.ErrLengthOrHashMismatch{}} {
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
				f.lookup["/release/metadata/2.root.json"] = expired.rootDoc(t, 2, f.root, f.target, f.root[0])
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
			if _, err := repo.Open(t.Context()); !errors.Is(err, refusal) {
				t.Fatalf("invalid metadata: %v", err)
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

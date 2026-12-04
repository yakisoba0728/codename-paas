//go:build integration

package agentupgrade

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"testing"
	"time"

	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

// The experimental TUF repository of one run, laid out as deploy/systemd/README.md describes the release mirror:
// metadata/ for the roles and targets/<channel>/<os>/<arch>/<component>/<version>, latest and <version>.sigstore.json.
// Its keys are generated for the run; only the root document leaves the run, as the host's installed anchor.
const (
	channel   = "stable"
	component = "codename-agent"
	installed = "v0.1.0"
	next      = "v0.1.1"
)

type tufKey struct {
	key    *metadata.Key
	signer signature.Signer
}

type labRepository struct {
	dir                      string
	expiry                   time.Time
	roots                    [3]tufKey
	targets, snapshot, stamp tufKey
	rootDocument             []byte
}

// release is the signed description the product checks (internal/platform/update/repository.go Release).
type release struct {
	Version         string    `json:"version"`
	MinSafeVersion  string    `json:"minSafeVersion"`
	Channel         string    `json:"channel"`
	Component       string    `json:"component"`
	OS              string    `json:"os"`
	Arch            string    `json:"arch"`
	PublishedAt     time.Time `json:"publishedAt"`
	ObservedSince   time.Time `json:"observedSince"`
	CompatibleUntil time.Time `json:"compatibleUntil"`
}

func newTUFKey(t *testing.T) tufKey {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := metadata.KeyFromPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := signature.LoadSigner(private, crypto.Hash(0))
	if err != nil {
		t.Fatal(err)
	}
	return tufKey{key, signer}
}

func sign[T metadata.Roles](t *testing.T, document *metadata.Metadata[T], key tufKey) []byte {
	t.Helper()
	if _, err := document.Sign(key.signer); err != nil {
		t.Fatal(err)
	}
	raw, err := document.ToBytes(true)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// newLabRepository signs a root of the D-058 shape the product requires (store.go separateRoles): three root keys
// with a threshold of two, and one separate key per other role.
func newLabRepository(t *testing.T, dir string) *labRepository {
	t.Helper()
	r := &labRepository{dir: dir, expiry: time.Now().Add(2 * time.Hour).UTC().Truncate(time.Second),
		roots: [3]tufKey{newTUFKey(t), newTUFKey(t), newTUFKey(t)}, targets: newTUFKey(t), snapshot: newTUFKey(t), stamp: newTUFKey(t)}
	doc := metadata.Root(r.expiry)
	doc.Signed.ConsistentSnapshot = false
	for role, keys := range map[string][]tufKey{metadata.ROOT: r.roots[:], metadata.TARGETS: {r.targets}, metadata.SNAPSHOT: {r.snapshot}, metadata.TIMESTAMP: {r.stamp}} {
		for _, key := range keys {
			if err := doc.Signed.AddKey(key.key, role); err != nil {
				t.Fatal(err)
			}
		}
	}
	doc.Signed.Roles[metadata.ROOT].Threshold = 2
	if _, err := doc.Sign(r.roots[0].signer); err != nil {
		t.Fatal(err)
	}
	r.rootDocument = sign(t, doc, r.roots[1])
	return r
}

// described is one signed release entry: its bytes and description.
type described struct {
	name        string // version, "latest" or "<version>.sigstore.json"
	payload     []byte
	description *release // nil for bundles
	served      []byte   // nil: serve payload; otherwise the bytes the mirror hands out
}

func describe(version, minimum string) *release {
	now := time.Now().UTC().Truncate(time.Second)
	return &release{Version: version, MinSafeVersion: minimum, Channel: channel, Component: component, OS: "linux", Arch: "amd64",
		PublishedAt: now.Add(-72 * time.Hour), ObservedSince: now.Add(-120 * time.Hour), CompatibleUntil: now.Add(24 * time.Hour)}
}

// publish replaces the mirror with targets version 1 signed by the run's targets key, and snapshot and timestamp that
// link to it. Each case starts from an empty agent state, so every case publishes version 1 of every role.
func (r *labRepository) publish(t *testing.T, entries []described) {
	t.Helper()
	// The directory itself is the host's bind mount; only its contents change.
	children, err := os.ReadDir(r.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, child := range children {
		if err := os.RemoveAll(filepath.Join(r.dir, child.Name())); err != nil {
			t.Fatal(err)
		}
	}
	targets := metadata.Targets(r.expiry)
	prefix := path.Join(channel, "linux", "amd64", component)
	for _, entry := range entries {
		name := path.Join(prefix, entry.name)
		sum := sha256.Sum256(entry.payload)
		file := &metadata.TargetFiles{Path: name, Length: int64(len(entry.payload)), Hashes: metadata.Hashes{"sha256": sum[:]}}
		if entry.description != nil {
			custom, err := json.Marshal(entry.description)
			if err != nil {
				t.Fatal(err)
			}
			file.Custom = new(json.RawMessage(custom))
		}
		targets.Signed.Targets[name] = file
		served := entry.payload
		if entry.served != nil {
			served = entry.served
		}
		r.write(t, path.Join("targets", name), served)
	}
	rawTargets := sign(t, targets, r.targets)
	snapshot := metadata.Snapshot(r.expiry)
	snapshot.Signed.Meta["targets.json"] = link(rawTargets)
	rawSnapshot := sign(t, snapshot, r.snapshot)
	stamp := metadata.Timestamp(r.expiry)
	stamp.Signed.Meta["snapshot.json"] = link(rawSnapshot)
	r.write(t, "metadata/1.root.json", r.rootDocument)
	r.write(t, "metadata/root.json", r.rootDocument)
	r.write(t, "metadata/targets.json", rawTargets)
	r.write(t, "metadata/snapshot.json", rawSnapshot)
	r.write(t, "metadata/timestamp.json", sign(t, stamp, r.stamp))
}

func link(raw []byte) *metadata.MetaFiles {
	sum := sha256.Sum256(raw)
	return &metadata.MetaFiles{Version: 1, Length: int64(len(raw)), Hashes: metadata.Hashes{"sha256": sum[:]}}
}

func (r *labRepository) write(t *testing.T, name string, data []byte) {
	t.Helper()
	target := filepath.Join(r.dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

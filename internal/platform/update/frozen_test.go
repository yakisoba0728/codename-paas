//go:build linux

package update

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"testing"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"
)

// TestFreezeReleaseFixture signs the frozen previous release and candidate
// that the VM-less E2E-18 journey installs (06 §7.1). It writes only when
// CODENAME_FREEZE_RELEASES names the output directory, and keeps no keys.
// Generation 1 publishes v1.0.0 as latest; generation 2 adds v1.1.0.
// Bundles carry the binary SHA-256 for the test's keyless stand-in. Each
// binary is a minimal executable that exits 0, so the candidate's
// "upgrade expand" succeeds without a database.
func TestFreezeReleaseFixture(t *testing.T) {
	out := os.Getenv("CODENAME_FREEZE_RELEASES")
	if out == "" {
		t.Skip("CODENAME_FREEZE_RELEASES is not set")
	}
	f := newFixture(t, Server)
	f.expiry = time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC)
	published := time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC)
	files := map[string][]byte{"root.json": f.rootDoc(t, 1, f.root, f.target, f.root[:2]...)}
	var releases []Release
	for generation, version := range []string{"v1.0.0", "v1.1.0"} {
		at := published.Add(time.Duration(generation) * 72 * time.Hour)
		releases = append(releases, Release{Version: version, MinSafeVersion: "v1.0.0", Channel: "stable", Component: Server,
			OS: "linux", PublishedAt: at, ObservedSince: at.Add(-48 * time.Hour), CompatibleUntil: f.expiry})
		doc := metadata.Targets(f.expiry)
		doc.Signed.Version = int64(generation + 1)
		for _, arch := range []string{"amd64", "arm64"} {
			frozenTargets(t, doc, files, releases, arch)
		}
		f.publish(t, int64(generation+1), signed(t, doc, f.target[0]))
		for _, role := range []string{metadata.TIMESTAMP, metadata.SNAPSHOT, metadata.TARGETS} {
			files[fmt.Sprintf("%d/%s.json", generation+1, role)] = f.lookup["/release/metadata/"+role+".json"]
		}
	}
	for name, raw := range files {
		target := filepath.Join(out, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// frozenTargets signs every release for arch into doc and files and points
// latest at the newest one.
func frozenTargets(t *testing.T, doc *metadata.Metadata[metadata.TargetsType], files map[string][]byte, releases []Release, arch string) {
	t.Helper()
	for i, release := range releases {
		release.Arch = arch
		custom, err := json.Marshal(release)
		if err != nil {
			t.Fatal(err)
		}
		prefix := path.Join(release.Channel, release.OS, arch, release.Component)
		binary := frozenExecutable(t, arch, release.Version)
		sum := sha256.Sum256(binary)
		for suffix, data := range map[string][]byte{release.Version: binary, release.Version + ".sigstore.json": []byte(hex.EncodeToString(sum[:]))} {
			name := path.Join(prefix, suffix)
			doc.Signed.Targets[name] = &metadata.TargetFiles{Path: name, Length: int64(len(data)), Hashes: digestFor(data), Custom: new(json.RawMessage(custom))}
			files["targets/"+name] = data
		}
		if i == len(releases)-1 {
			latest := *doc.Signed.Targets[path.Join(prefix, release.Version)]
			latest.Path = path.Join(prefix, "latest")
			doc.Signed.Targets[latest.Path] = &latest
		}
	}
}

// frozenExecutable is a static ELF64 program for arch that exits 0, followed
// by a "codename-server <version> frozen" trailer that names the release.
func frozenExecutable(t *testing.T, arch, version string) []byte {
	t.Helper()
	const base, headers = 0x400000, 64 + 56
	machine, code := map[string]uint16{"amd64": 0x3e, "arm64": 0xb7}[arch], map[string][]byte{
		"amd64": {0x31, 0xff, 0xb8, 0x3c, 0, 0, 0, 0x0f, 0x05},                // xor edi, edi; mov eax, 60; syscall
		"arm64": {0, 0, 0x80, 0xd2, 0xa8, 0x0b, 0x80, 0xd2, 0x01, 0, 0, 0xd4}, // mov x0, #0; mov x8, #93; svc #0
	}[arch]
	if code == nil {
		t.Fatalf("no frozen executable for %s", arch)
	}
	program := append(code, "\ncodename-server "+version+" frozen\n"...)
	size := uint64(headers + len(program))
	out := []byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	out = binary.LittleEndian.AppendUint16(out, 2) // ET_EXEC
	out = binary.LittleEndian.AppendUint16(out, machine)
	out = binary.LittleEndian.AppendUint32(out, 1)
	out = binary.LittleEndian.AppendUint64(out, base+headers) // entry
	out = binary.LittleEndian.AppendUint64(out, 64)           // program headers
	out = binary.LittleEndian.AppendUint64(out, 0)            // no section headers
	out = binary.LittleEndian.AppendUint32(out, 0)
	for _, field := range []uint16{64, 56, 1, 0, 0, 0} {
		out = binary.LittleEndian.AppendUint16(out, field)
	}
	out = binary.LittleEndian.AppendUint32(out, 1) // PT_LOAD
	out = binary.LittleEndian.AppendUint32(out, 5) // R+X
	for _, field := range []uint64{0, base, base, size, size, 0x10000} {
		out = binary.LittleEndian.AppendUint64(out, field)
	}
	return append(out, program...)
}

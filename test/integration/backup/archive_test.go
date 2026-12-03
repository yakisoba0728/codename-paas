package backup_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/backup"
	"github.com/codename-dev/codename/internal/platform/work"
)

var installation = work.ID{1, 2, 3}
var now = time.Date(2026, time.December, 3, 0, 0, 0, 0, time.UTC)

type memoryObjects map[string][]byte

func (m memoryObjects) Put(_ context.Context, key string, value []byte) error {
	m[key] = bytes.Clone(value)
	return nil
}

func (m memoryObjects) Get(_ context.Context, key string) ([]byte, error) {
	if data, ok := m[key]; ok {
		return bytes.Clone(data), nil
	}
	return nil, backup.ErrObjectMissing
}

type dumpFunc func(context.Context, io.Writer) error

func (f dumpFunc) Dump(ctx context.Context, w io.Writer) error { return f(ctx, w) }

type restoreFunc func(context.Context, io.Reader) error

func (f restoreFunc) Restore(ctx context.Context, r io.Reader) error { return f(ctx, r) }

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func privateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	must(t, os.Chmod(dir, 0o700))
	return dir
}

func newSigningKey(t *testing.T) (ed25519.PublicKey, func([]byte) ([]byte, error)) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	must(t, err)
	return pub, func(msg []byte) ([]byte, error) { return ed25519.Sign(priv, msg), nil }
}

func TestArchiveVerifiesBeforeRestore(t *testing.T) {
	ctx := t.Context()
	objects := memoryObjects{}
	archive, err := backup.NewArchive(objects, privateDir(t), 4*backup.ObjectSize)
	must(t, err)
	recipient, identity, err := backup.GenerateRecoveryKey()
	must(t, err)
	t.Cleanup(identity.Destroy)
	key, sign := newSigningKey(t)
	payload := bytes.Repeat([]byte("postgres secret fixture"), backup.ObjectSize/20)
	m, err := archive.Create(ctx, dumpFunc(func(_ context.Context, out io.Writer) error {
		_, err := out.Write(payload)
		return err
	}), installation, now, recipient, sign)
	must(t, err)
	loaded, err := archive.LoadManifest(ctx, m.Digest, installation, key, identity)
	must(t, err)
	if loaded.Digest != m.Digest || len(objects) < 3 {
		t.Fatal("missing archived chunks or manifest")
	}
	target := restoreFunc(func(_ context.Context, reader io.Reader) error {
		got, err := io.ReadAll(reader)
		must(t, err)
		if !bytes.Equal(got, payload) {
			t.Fatal("restored bytes differ")
		}
		return nil
	})
	must(t, archive.Restore(ctx, loaded, installation, key, identity, target))

	reject := restoreFunc(func(context.Context, io.Reader) error {
		t.Fatal("unverified backup reached restore")
		return nil
	})
	check := func(manifest backup.Manifest, scope work.ID, want error) {
		t.Helper()
		if err := archive.Restore(ctx, manifest, scope, key, identity, reject); !errors.Is(err, want) {
			t.Fatalf("restore error %v, want %v", err, want)
		}
	}
	_, wrongIdentity, err := backup.GenerateRecoveryKey()
	must(t, err)
	t.Cleanup(wrongIdentity.Destroy)
	requireError(t, archive.Restore(ctx, m, installation, key, wrongIdentity, reject), backup.ErrIntegrity)
	tampered := m
	tampered.CreatedAt = m.CreatedAt.Add(time.Minute)
	check(tampered, installation, backup.ErrManifest)
	check(m, work.ID{2}, backup.ErrManifest)
	part := objects["archives/"+m.Digest.String()+"/0"]
	if bytes.Contains(part, payload[:100]) {
		t.Fatal("plaintext uploaded")
	}
	part[len(part)-1] ^= 1
	check(m, installation, backup.ErrIntegrity)
}

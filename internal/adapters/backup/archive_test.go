package backup

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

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
	return nil, ErrObjectMissing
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
	archive, err := NewArchive(objects, privateDir(t), 4*ObjectSize)
	must(t, err)
	recipient, identity, err := GenerateRecoveryKey()
	must(t, err)
	t.Cleanup(identity.Destroy)
	key, sign := newSigningKey(t)
	payload := bytes.Repeat([]byte("postgres secret fixture"), ObjectSize/20)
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
	check := func(manifest Manifest, scope work.ID, want error) {
		t.Helper()
		if err := archive.Restore(ctx, manifest, scope, key, identity, reject); !errors.Is(err, want) {
			t.Fatalf("restore error %v, want %v", err, want)
		}
	}
	_, wrongIdentity, err := GenerateRecoveryKey()
	must(t, err)
	t.Cleanup(wrongIdentity.Destroy)
	requireError(t, archive.Restore(ctx, m, installation, key, wrongIdentity, reject), ErrIntegrity)
	tampered := m
	tampered.CreatedAt = m.CreatedAt.Add(time.Minute)
	check(tampered, installation, ErrManifest)
	check(m, work.ID{2}, ErrManifest)
	part := objects["archives/"+m.Digest.String()+"/0"]
	if bytes.Contains(part, payload[:100]) {
		t.Fatal("plaintext uploaded")
	}
	part[len(part)-1] ^= 1
	check(m, installation, ErrIntegrity)
}
func requireError(t *testing.T, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("error = %v, want %v", got, want)
	}
}

func TestArchiveAbortsBeforePublishingManifest(t *testing.T) {
	ctx := t.Context()
	objects := memoryObjects{}
	dir := privateDir(t)
	a, err := NewArchive(objects, dir, ObjectSize)
	must(t, err)
	pub, sign := newSigningKey(t)
	recipient, key, err := GenerateRecoveryKey()
	must(t, err)
	t.Cleanup(key.Destroy)
	dump := dumpFunc(func(_ context.Context, dst io.Writer) error {
		_, err := dst.Write(bytes.Repeat([]byte{8}, ObjectSize))
		return err
	})
	_, err = a.Create(ctx, dump, installation, now, recipient, sign)
	requireError(t, err, ErrArchiveSize)
	if len(objects) != 0 {
		t.Fatal("incomplete dump was uploaded")
	}
	small := dumpFunc(func(_ context.Context, dst io.Writer) error {
		_, err := dst.Write([]byte("archive"))
		return err
	})
	_, err = a.Create(ctx, small, installation, now, "invalid", sign)
	requireError(t, err, ErrManifest)
	m, err := a.Create(ctx, small, installation, now, recipient, sign)
	must(t, err)
	must(t, a.Verify(ctx, m, installation, pub, key))
	delete(objects, "archives/"+m.Digest.String()+"/0")
	requireError(t, a.Verify(ctx, m, installation, pub, key), ErrObjectMissing)
	delete(objects, manifestKey(m.Digest))
	_, err = a.LoadManifest(ctx, m.Digest, installation, pub, key)
	requireError(t, err, ErrObjectMissing)
}

func TestKeyFilesAreReadAfterDumpAndAuthenticatedBeforeRestore(t *testing.T) {
	ctx := t.Context()
	objects := memoryObjects{}
	archive, err := NewArchive(objects, privateDir(t), 16*ObjectSize)
	must(t, err)
	recipient, identity, err := GenerateRecoveryKey()
	must(t, err)
	t.Cleanup(identity.Destroy)
	public, sign := newSigningKey(t)
	wrapped := append([]byte(`{"wrapped":"`), bytes.Repeat([]byte("x"), ObjectSize)...)
	wrapped = append(wrapped, []byte(`"}`)...)
	keys := KeyFiles{Wrapped: wrapped, Recipients: []byte(`{"runtime":"public-recipient"}`)}
	dumped, restored := false, false
	dump := dumpFunc(func(_ context.Context, out io.Writer) error {
		_, err := io.WriteString(out, "database bytes")
		dumped = true
		return err
	})
	manifest, err := archive.CreateWithKeyFiles(ctx, dump, installation, now, recipient, sign, func(context.Context) (KeyFiles, error) {
		if !dumped {
			t.Fatal("key files were read before the database dump finished")
		}
		return keys, nil
	})
	must(t, err)
	for _, data := range objects {
		if bytes.Contains(data, []byte("public-recipient")) || bytes.Contains(data, []byte("database bytes")) {
			t.Fatal("key files or database contents are stored unencrypted")
		}
	}
	target := restoreFunc(func(_ context.Context, in io.Reader) error {
		raw, err := io.ReadAll(in)
		restored = true
		if string(raw) != "database bytes" {
			t.Fatal("restore SQL stream contains unexpected data")
		}
		return err
	})
	copyKeys := func(_ context.Context, recovered KeyFiles) error {
		if !restored || !bytes.Equal(recovered.Wrapped, keys.Wrapped) || !bytes.Equal(recovered.Recipients, keys.Recipients) {
			t.Fatal("the restored key files differ from the post-dump snapshot")
		}
		return nil
	}
	requireError(t, archive.Restore(ctx, manifest, installation, public, identity, target), ErrManifest)
	must(t, archive.RestoreWithKeyFiles(ctx, manifest, installation, public, identity, target, copyKeys))
	restored = false
	objects[keyFilesPath(manifest.Digest, 1)][0] ^= 1
	requireError(t, archive.RestoreWithKeyFiles(ctx, manifest, installation, public, identity, target, copyKeys), ErrIntegrity)
	if restored {
		t.Fatal("a corrupted key member reached the restore transaction")
	}
}

type archiveReadError struct{ err error }

func (r archiveReadError) Read([]byte) (int, error) { return 0, r.err }

func TestArchiveLocalReadFailurePreservesCause(t *testing.T) {
	ioFailure := &os.PathError{Op: "read", Path: "archive", Err: errors.New("fixture disk read failure")}
	_, err := decryptArchive(archiveReadError{ioFailure}, nil)
	requireError(t, err, ioFailure)
	_, err = decryptArchive(strings.NewReader("broken header"), nil)
	requireError(t, err, ErrIntegrity)

	key, err := age.GenerateHybridIdentity()
	must(t, err)
	var cipher bytes.Buffer
	writer, err := age.Encrypt(&cipher, key.Recipient())
	must(t, err)
	_, err = writer.Write(make([]byte, 128<<10))
	must(t, err)
	must(t, writer.Close())
	input := io.MultiReader(bytes.NewReader(cipher.Bytes()[:16<<10]), archiveReadError{ioFailure})
	plain, err := decryptArchive(input, key)
	must(t, err)
	requireError(t, authenticateArchive(plain), ioFailure)
	plain, err = decryptArchive(bytes.NewReader(cipher.Bytes()[:16<<10]), key)
	must(t, err)
	requireError(t, authenticateArchive(plain), ErrIntegrity)
}

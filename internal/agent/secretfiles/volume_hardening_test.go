package secretfiles

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestFallbackVolumeRequiresPrivateOwnedDirectory(t *testing.T) {
	parent := t.TempDir()
	shared := filepath.Join(parent, "shared")
	if err := os.Mkdir(shared, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o755); err != nil {
		t.Fatal(err)
	}
	if v, err := openFallback(shared, "fixture"); !errors.Is(err, ErrVolume) || v != nil {
		t.Fatalf("shared fallback accepted: %v, %v", v, err)
	}
	private := filepath.Join(parent, "private")
	if err := os.Mkdir(private, 0o700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(parent, "alias")
	if err := os.Symlink(private, alias); err != nil {
		t.Fatal(err)
	}
	if v, err := openFallback(alias, "fixture"); !errors.Is(err, ErrVolume) || v != nil {
		t.Fatalf("symlink fallback accepted: %v, %v", v, err)
	}
	volume, err := openFallback(private, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := volume.Close(); err != nil {
			t.Error(err)
		}
	})
	assertVolumeLifetime(t, volume)
}

func assertVolumeLifetime(t *testing.T, volume *Volume) {
	t.Helper()
	const name = "FIXTURE"
	if err := volume.write(name, []byte("fixture value")); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(volume.Path(), name)
	info, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Errorf("secret permissions = %o, want 600", got)
	}
	if err := volume.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("closed volume still exposes its file: %v", err)
	}
	if err := volume.write(name, []byte("later value")); !errors.Is(err, ErrVolume) {
		t.Errorf("closed volume accepted a write: %v", err)
	}
}

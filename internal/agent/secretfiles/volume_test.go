package secretfiles

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/codename-dev/codename/internal/platform/secretvalue"
)

func TestCompatEnvRequiresRegularFile(t *testing.T) {
	dir := t.TempDir()
	const secret = "fixture"
	target := filepath.Join(dir, "TOKEN")
	if err := os.WriteFile(target, []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	entry, err := NewEntry("TOKEN", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := entry.WithCompatEnv(root, func(key string, value secretvalue.Value) error {
		return value.Reveal(func(raw []byte) error {
			if key != "TOKEN" || string(raw) != secret {
				t.Error("unexpected compat environment value")
			}
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}

	for name, destination := range map[string]string{"ABSOLUTE": target, "RELATIVE": "TOKEN"} {
		if err := os.Symlink(destination, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
		link, err := NewEntry(name, true)
		if err != nil {
			t.Fatal(err)
		}
		err = link.WithCompatEnv(root, func(string, secretvalue.Value) error {
			t.Error("compat callback ran for a symbolic link")
			return nil
		})
		if !errors.Is(err, ErrCompat) {
			t.Errorf("%s: got %v, want ErrCompat", name, err)
		}
	}
}

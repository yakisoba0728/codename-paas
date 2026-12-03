package validate

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenRegularRejectsReplacementAfterLstat(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"key", "other"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	before, err := root.Lstat("key")
	if err != nil {
		t.Fatal(err)
	}
	if err := root.Rename("key", "original"); err != nil {
		t.Fatal(err)
	}
	if err := root.Symlink("other", "key"); err != nil {
		t.Fatal(err)
	}
	file, _, err := openVerified(root, "key", os.O_RDONLY, before)
	if file != nil {
		_ = file.Close()
	}
	if !errors.Is(err, os.ErrInvalid) || file != nil {
		t.Fatalf("opening a replaced path returned file=%v, err=%v", file != nil, err)
	}
}

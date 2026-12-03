//go:build unix

package validate_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/testkit"
)

func TestOpenRegularRejectsFIFOReplacementWithoutBlocking(t *testing.T) {
	fifo := testkit.MakeFIFO(t)
	dir := filepath.Dir(fifo)
	key := filepath.Join(dir, "key")
	if err := os.WriteFile(key, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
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
	if err := root.Rename(filepath.Base(fifo), "key"); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		file, _, err := validate.OpenVerifiedForTest(root, "key", before)
		if file != nil {
			_ = file.Close()
		}
		result <- err
	}()
	select {
	case err := <-result:
		if !errors.Is(err, os.ErrInvalid) {
			t.Fatalf("opening a FIFO replacement returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("opening a FIFO replacement blocked")
	}
}

package bootstrap

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/codename-dev/codename/internal/testkit"
)

func signingKeyTestDir(t *testing.T) string {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("requires non-root UID")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestR2VSigningKeyFileChecks(t *testing.T) {
	dir := signingKeyTestDir(t)
	seed := bytes.Repeat([]byte{7}, 32)
	write := func(name string, data []byte, mode os.FileMode) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for _, ok := range []string{write("ok400", seed, 0o400), write("ok600", seed, 0o600)} {
		if _, err := readSigningKey(ok); err != nil {
			t.Fatalf("%s: %v", filepath.Base(ok), err)
		}
	}
	absoluteLink := filepath.Join(dir, "absolute-link")
	if err := os.Symlink(filepath.Join(dir, "ok400"), absoluteLink); err != nil {
		t.Fatal(err)
	}
	relativeLink := filepath.Join(dir, "relative-link")
	if err := os.Symlink("ok400", relativeLink); err != nil {
		t.Fatal(err)
	}
	hard := write("hard", seed, 0o400)
	if err := os.Link(hard, filepath.Join(dir, "hard2")); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{
		"group-readable 0640": write("g640", seed, 0o640),
		"world-readable 0644": write("w644", seed, 0o644),
		"executable 0700":     write("x700", seed, 0o700),
		"short 31 bytes":      write("short", seed[:31], 0o400),
		"long 33 bytes":       write("long", append(append([]byte{}, seed...), 1), 0o400),
		"absolute symlink":    absoluteLink,
		"relative symlink":    relativeLink,
		"hard link (nlink=2)": hard,
		"directory":           sub,
		"relative path":       "ok400",
		"unclean path":        dir + "/sub/../ok400",
		"missing":             filepath.Join(dir, "absent"),
	} {
		if _, err := readSigningKey(path); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	t.Run("FIFO", func(t *testing.T) {
		if _, err := readSigningKey(testkit.MakeFIFO(t)); err == nil {
			t.Error("FIFO accepted")
		}
	})
}

func TestR2VSigningKeyRejectsUntrustedDirectory(t *testing.T) {
	dir := signingKeyTestDir(t)
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	seed := bytes.Repeat([]byte{7}, 32)
	dirLink := filepath.Join(dir, "dir-link")
	if err := os.Symlink("sub", dirLink); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "key"), seed, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readSigningKey(filepath.Join(sub, "key")); err != nil {
		t.Fatalf("key in a private directory rejected: %v", err)
	}
	if _, err := readSigningKey(filepath.Join(dirLink, "key")); err == nil {
		t.Error("symlinked directory accepted")
	}
	if err := os.Chmod(sub, 0o770); err != nil {
		t.Fatal(err)
	}
	if _, err := readSigningKey(filepath.Join(sub, "key")); err == nil {
		t.Error("group-writable directory accepted")
	}
}

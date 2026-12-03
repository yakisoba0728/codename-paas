//go:build linux

package bootstrap

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestListenProtectsSocketPath(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "s")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if listener, err := Listen(path); err == nil {
		_ = listener.Close()
		t.Fatal("listener replaced an existing file")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		t.Fatalf("existing entry was changed: %v %v", info, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	listener, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("closed listener left an entry: %v", err)
	}
}

func TestListenRejectsWritableOrSymlinkParent(t *testing.T) {
	dir := t.TempDir()
	shared := filepath.Join(dir, "shared")
	if err := os.Mkdir(shared, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o777); err != nil {
		t.Fatal(err)
	}
	private := filepath.Join(shared, "private")
	if err := os.Mkdir(private, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(private, link); err != nil {
		t.Fatal(err)
	}
	for _, parent := range []string{shared, private, link} {
		if listener, err := Listen(filepath.Join(parent, "s")); err == nil {
			_ = listener.Close()
			t.Errorf("accepted unsafe socket directory %s", parent)
		}
	}
}

func TestListenPreservesLiveSocketAndSymlink(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "live.sock")
	listener, err := Listen(target)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	link := filepath.Join(dir, "link.sock")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{target, link} {
		before, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		second, err := Listen(path)
		if err == nil {
			_ = second.Close()
			t.Fatalf("replaced %s", path)
		}
		after, err := os.Lstat(path)
		if err != nil || !os.SameFile(before, after) {
			t.Fatalf("existing socket path changed: %v", err)
		}
	}
}

//go:build linux

package update

import (
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/platform/validate"
)

// openParent opens the directory of a configured file after the same trust
// check that execargv applies to executable and working directories.
func openParent(name string) (*os.Root, string, error) {
	if !filepath.IsAbs(name) || filepath.Clean(name) != name {
		return nil, "", ErrPolicy
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(name))
	if err != nil {
		return nil, "", err
	}
	if !execargv.TrustedDirectory(dir) {
		return nil, "", ErrPolicy
	}
	root, err := os.OpenRoot(dir)
	return root, filepath.Base(name), err
}

// ReadFile reads a bounded local installation file with safe ownership, mode and a single link.
func ReadFile(name string, limit int64) ([]byte, error) {
	root, base, err := openParent(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	info, err := root.Lstat(base)
	if err != nil {
		return nil, err
	}
	if !safeFile(info, limit) {
		return nil, ErrPolicy
	}
	file, err := root.OpenFile(base, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) || !safeFile(opened, limit) {
		return nil, ErrPolicy
	}
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if int64(len(raw)) > limit {
		return nil, ErrPolicy
	}
	return raw, err
}

func safeFile(info os.FileInfo, limit int64) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Nlink == 1 && info.Mode().IsRegular() && validate.OwnedByRootOrUser(info) &&
		info.Mode().Perm()&0o022 == 0 && info.Size() <= limit
}

// WriteFile atomically replaces a file in a trusted directory and makes the rename durable.
func WriteFile(name string, data []byte, mode os.FileMode) error {
	root, base, err := openParent(name)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	temp := ".update-" + rand.Text()
	file, err := root.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = root.Remove(temp) }()
	if err := writeAndSync(file, data, mode); err != nil {
		return err
	}
	if err := root.Rename(temp, base); err != nil {
		return err
	}
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

// RemoveFile removes a file from a trusted directory. A missing file is not an error.
func RemoveFile(name string) error {
	root, base, err := openParent(name)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if err := root.Remove(base); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func writeAndSync(file *os.File, data []byte, mode os.FileMode) (err error) {
	defer func() { err = errors.Join(err, file.Close()) }()
	if _, err := file.Write(data); err != nil {
		return err
	}
	if err := file.Chmod(mode); err != nil {
		return err
	}
	return file.Sync()
}

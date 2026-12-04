package bootstrap

import (
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"

	"github.com/codename-dev/codename/internal/platform/validate"
)

// WithLock serializes rotation with local setup and backup key-file operations.
func (f SecretKeyFiles) WithLock(run func() error) error {
	dir, err := openKeyDirectory(f.Manifest)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	lock, err := dir.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	if err := lockKeyDirectory(lock); err != nil {
		return err
	}
	return run()
}

func openKeyDirectory(path string) (*os.Root, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errSecretKeyConfiguration
	}
	parent, err := filepath.Rel("/", filepath.Dir(path))
	if err != nil || !filepath.IsLocal(parent) {
		return nil, errSecretKeyConfiguration
	}
	root, err := os.OpenRoot("/")
	if err != nil {
		return nil, secretKeyFileError(err)
	}
	defer func() { _ = root.Close() }()
	for cur := parent; ; cur = filepath.Dir(cur) {
		info, err := root.Lstat(cur)
		if err != nil {
			return nil, secretKeyFileError(err)
		}
		if !rootKeyDirectory(info, cur != parent) {
			return nil, errSecretKeyPermissions
		}
		if cur == filepath.Dir(cur) {
			break
		}
	}
	dir, err := root.OpenRoot(parent)
	if err != nil {
		return nil, secretKeyFileError(err)
	}
	info, err := dir.Stat(".")
	if err != nil {
		_ = dir.Close()
		return nil, secretKeyFileError(err)
	}
	if !rootKeyDirectory(info, false) {
		_ = dir.Close()
		return nil, errSecretKeyPermissions
	}
	return dir, nil
}

func rootKeyDirectory(info os.FileInfo, stickyAllowed bool) bool {
	return validate.OwnedByRoot(info) && info.IsDir() &&
		(info.Mode().Perm()&0o022 == 0 || (stickyAllowed && info.Mode()&os.ModeSticky != 0))
}

func publishSecretKeyFile(path string, uid int, data []byte, limit int64) error {
	if len(data) == 0 || int64(len(data)) > limit {
		return errSecretKeyConfiguration
	}
	dir, err := openKeyDirectory(path)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	tmp := ".secret-key-" + rand.Text()
	file, err := dir.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Remove(tmp) }()
	writeErr := writeKeyReplacement(file, uid, data)
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return err
	}
	if err := dir.Rename(tmp, filepath.Base(path)); err != nil {
		return err
	}
	syncDir, err := dir.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(syncDir.Sync(), syncDir.Close())
}

func writeKeyReplacement(file *os.File, uid int, data []byte) error {
	if _, err := file.Write(data); err != nil {
		return err
	}
	if err := file.Chmod(0o400); err != nil {
		return err
	}
	if err := file.Chown(uid, -1); err != nil {
		return err
	}
	return file.Sync()
}

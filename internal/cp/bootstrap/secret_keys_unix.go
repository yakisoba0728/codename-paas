//go:build unix

package bootstrap

import (
	"crypto/ed25519"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

func openSecretKeyFile(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
}

// lockKeyDirectory takes the key directory's lock without waiting; the lock
// ends when lock is closed.
func lockKeyDirectory(lock *os.File) error {
	return syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}

// The signer can traverse the key directory and open its seed by ID.
func readCheckpointSignerSeed(path string, uid int) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errSecretKeyConfiguration
	}
	// The signer has search permission on the key directory but cannot open
	// it for listing, as os.OpenRoot would require.
	relative, err := filepath.Rel("/", path)
	if err != nil || !filepath.IsLocal(relative) {
		return nil, errSecretKeyConfiguration
	}
	file, err := os.OpenFile(filepath.Join("/", relative), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, secretKeyFileError(err)
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, secretKeyFileError(err)
	}
	if !validSecretKeyFile(info, uid) || info.Mode().Perm() != 0o400 || info.Size() != ed25519.SeedSize {
		return nil, errSecretKeyPermissions
	}
	seed, err := io.ReadAll(io.LimitReader(file, ed25519.SeedSize+1))
	if err != nil {
		clear(seed)
		return nil, secretKeyFileError(err)
	}
	if len(seed) != ed25519.SeedSize {
		clear(seed)
		return nil, errSecretKeyConfiguration
	}
	return seed, nil
}

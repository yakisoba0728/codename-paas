//go:build linux

package recovery

import (
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
)

const CheckpointPath = "/etc/codename/checkpoint-credential"
const MaxCheckpointCredential = 8192

var ErrCheckpointCredential = errors.New("checkpoint credential unavailable or invalid")

// Generation zero is the credential path used by installations before generation tracking.
func CheckpointCredentialPath(path string, generation uint64) string {
	if generation == 0 {
		return path
	}
	return filepath.Join(path+".d", strconv.FormatUint(generation, 10))
}

func PrepareCheckpointDirectory(path string) error {
	parent, err := checkpointDirectory(path)
	if err != nil {
		return err
	}
	defer func() { _ = parent.Close() }()
	name := filepath.Base(path) + ".d"
	created := parent.Mkdir(name, 0o700)
	if created != nil && !errors.Is(created, os.ErrExist) {
		return ErrCheckpointCredential
	}
	info, err := parent.Lstat(name)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o022 != 0 || !fileOwner(info, os.Geteuid()) {
		return ErrCheckpointCredential
	}
	// Opening the directory requires read access. The worker's 0400 file protects the credential.
	if os.Geteuid() == 0 && info.Mode().Perm()&0o055 != 0o055 {
		if err := parent.Chmod(name, 0o755); err != nil {
			return err
		}
	}
	directory, err := parent.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(directory.Sync(), directory.Close())
}

func PruneCheckpointCredentials(path string, current uint64) error {
	if current == 0 {
		return nil
	}
	root, err := checkpointDirectory(CheckpointCredentialPath(path, current))
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	dir, err := root.Open(".")
	if err != nil {
		return ErrCheckpointCredential
	}
	defer func() { _ = dir.Close() }()
	entries, err := dir.Readdirnames(-1)
	if err != nil {
		return ErrCheckpointCredential
	}
	for _, name := range entries {
		generation, err := strconv.ParseUint(name, 10, 64)
		if err == nil && generation > 0 && generation < current && name == strconv.FormatUint(generation, 10) {
			if err := root.Remove(name); err != nil {
				return ErrCheckpointCredential
			}
		}
	}
	parent, err := checkpointDirectory(path)
	if err != nil {
		return err
	}
	defer func() { _ = parent.Close() }()
	if err := parent.Remove(filepath.Base(path)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return ErrCheckpointCredential
	}
	return nil
}

func LockCheckpointCredential(path string) (func(), error) {
	root, err := checkpointDirectory(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	file, err := root.OpenFile(".checkpoint-credential.lock", os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, ErrCheckpointCredential
	}
	info, err := file.Stat()
	if err != nil || info.Mode() != 0o600 || !fileOwner(info, os.Geteuid()) ||
		syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		_ = file.Close()
		return nil, ErrCheckpointCredential
	}
	return func() { _ = file.Close() }, nil
}

func ReadCheckpointCredential(path string, owner int) ([]byte, error) {
	if owner <= 0 {
		return nil, ErrCheckpointCredential
	}
	root, err := checkpointDirectory(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.Join(ErrCheckpointCredential, os.ErrNotExist)
	}
	if err != nil {
		return nil, ErrCheckpointCredential
	}
	defer func() { _ = root.Close() }()
	file, err := root.OpenFile(filepath.Base(path), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.Join(ErrCheckpointCredential, os.ErrNotExist)
	}
	if err != nil {
		return nil, ErrCheckpointCredential
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || info.Mode() != 0o400 || !fileOwner(info, owner) ||
		info.Size() < 1 || info.Size() > MaxCheckpointCredential {
		return nil, ErrCheckpointCredential
	}
	raw, err := io.ReadAll(io.LimitReader(file, MaxCheckpointCredential+1))
	if err != nil || len(raw) == 0 || len(raw) > MaxCheckpointCredential {
		clear(raw)
		return nil, ErrCheckpointCredential
	}
	return raw, nil
}

// ReplaceCheckpointCredential publishes a worker-readable file only after verification.
func ReplaceCheckpointCredential(path string, owner int, raw []byte, verify func() error) error {
	if owner <= 0 || len(raw) == 0 || len(raw) > MaxCheckpointCredential || verify == nil {
		return ErrCheckpointCredential
	}
	root, err := checkpointDirectory(path)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	candidate := ".checkpoint-credential-" + rand.Text()
	file, err := root.OpenFile(candidate, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return ErrCheckpointCredential
	}
	defer func() {
		_ = file.Close()
		_ = root.Remove(candidate)
	}()
	if _, err := file.Write(raw); err != nil {
		return ErrCheckpointCredential
	}
	if err := verify(); err != nil {
		return err
	}
	if err := secureCheckpointCredential(file, owner); err != nil {
		return err
	}
	if err := root.Rename(candidate, filepath.Base(path)); err != nil {
		return ErrCheckpointCredential
	}
	dir, err := root.Open(".")
	if err != nil {
		return ErrCheckpointCredential
	}
	if errors.Join(dir.Sync(), dir.Close()) != nil {
		return ErrCheckpointCredential
	}
	return nil
}

func secureCheckpointCredential(file *os.File, owner int) error {
	err := file.Chmod(0o400)
	if err == nil {
		err = file.Chown(owner, -1)
	}
	if err == nil {
		err = file.Sync()
	}
	if errors.Join(err, file.Close()) != nil {
		return ErrCheckpointCredential
	}
	return nil
}

func checkpointDirectory(path string) (*os.Root, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, ErrCheckpointCredential
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, errors.Join(ErrCheckpointCredential, err)
	}
	info, err := root.Stat(".")
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o022 != 0 ||
		(!fileOwner(info, 0) && !fileOwner(info, os.Geteuid())) {
		_ = root.Close()
		return nil, ErrCheckpointCredential
	}
	return root, nil
}

func fileOwner(info os.FileInfo, owner int) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int64(stat.Uid) == int64(owner) && (info.IsDir() || stat.Nlink == 1)
}

// RemoveUncommittedCheckpointCredentials runs while the destination session lock is held.
func RemoveUncommittedCheckpointCredentials(path string, committed uint64) error {
	root, err := checkpointDirectory(CheckpointCredentialPath(path, 1))
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	directory, err := root.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = directory.Close() }()
	entries, err := directory.Readdirnames(-1)
	if err != nil {
		return ErrCheckpointCredential
	}
	for _, name := range entries {
		generation, err := strconv.ParseUint(name, 10, 64)
		if err == nil && generation > committed && name == strconv.FormatUint(generation, 10) {
			if err := root.Remove(name); err != nil {
				return ErrCheckpointCredential
			}
		}
	}
	return directory.Sync()
}

func CreateCheckpointCredential(path string, owner int, raw []byte) error {
	if owner <= 0 || len(raw) == 0 || len(raw) > MaxCheckpointCredential {
		return ErrCheckpointCredential
	}
	root, err := checkpointDirectory(path)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	name := filepath.Base(path)
	file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return ErrCheckpointCredential
	}
	defer func() { _ = file.Close() }()
	if _, err := file.Write(raw); err != nil {
		return ErrCheckpointCredential
	}
	if err := secureCheckpointCredential(file, owner); err != nil {
		return err
	}
	directory, err := root.Open(".")
	if err != nil {
		return ErrCheckpointCredential
	}
	return errors.Join(directory.Sync(), directory.Close())
}

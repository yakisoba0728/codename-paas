package bootstrap

import (
	"context"
	"crypto/rand"
	json "encoding/json/v2"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"time"

	"github.com/codename-dev/codename/internal/platform/execargv"

	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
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
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	return run()
}

func openKeyDirectory(path string) (*os.Root, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errSecretKeyConfiguration
	}
	parent := filepath.Dir(path)
	for cur := parent; ; cur = filepath.Dir(cur) {
		info, err := os.Lstat(cur)
		if err != nil || !rootKeyDirectory(info, cur != parent) {
			return nil, errSecretKeyPermissions
		}
		if cur == filepath.Dir(cur) {
			break
		}
	}
	dir, err := os.OpenRoot(parent)
	if err != nil {
		return nil, err
	}
	info, err := dir.Stat(".")
	if err == nil && rootKeyDirectory(info, false) {
		return dir, nil
	}
	_ = dir.Close()
	return nil, errSecretKeyPermissions
}

func rootKeyDirectory(info os.FileInfo, stickyAllowed bool) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == 0 && info.IsDir() &&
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

// The root command delegates only the public fingerprint request to the API UID.
func (f SecretKeyFiles) workerKeyReader() cpipc.SecretKeyReader {
	return func(ctx context.Context) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
		cred, err := apiPeerCredentials(f.APIUID)
		if err != nil {
			return nil, cpipc.ErrConfig
		}
		executable, err := os.Executable()
		if err != nil {
			return nil, cpipc.ErrUnavailable
		}
		path := os.Getenv("CODENAME_REGISTRY_INSPECTION_SOCKET")
		if path == "" {
			path = "/run/codename/registry-inspection/worker.sock"
		}
		args := []string{"install", "read-secret-key-ids", path, strconv.Itoa(f.WorkerUID)}
		program, err := execargv.Approve(execargv.Policy{Path: executable, Directory: "/", Timeout: 6 * time.Second,
			MaxOutput: 512 << 10, AllowArgs: func(input []string) bool { return slices.Equal(args, input) }})
		if err != nil {
			return nil, cpipc.ErrConfig
		}
		result, err := program.RunAs(ctx, *cred, args...)
		if err != nil {
			return nil, cpipc.ErrUnavailable
		}
		var ids map[ports.SecretPurpose]ports.SecretKeyIDs
		if json.Unmarshal(result.Stdout, &ids) != nil {
			return nil, cpipc.ErrUnavailable
		}
		return ids, nil
	}
}

func apiPeerCredentials(uid int) (*syscall.Credential, error) {
	if uid <= 0 || uint64(uid) >= 1<<32-1 {
		return nil, cpipc.ErrConfig
	}
	role, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return nil, err
	}
	gid, err := strconv.ParseUint(role.Gid, 10, 32)
	if err != nil || gid == 0 {
		return nil, cpipc.ErrConfig
	}
	names, err := role.GroupIds()
	if err != nil {
		return nil, err
	}
	var groups []uint32
	for _, name := range names {
		group, err := strconv.ParseUint(name, 10, 32)
		if err != nil || group == 0 {
			return nil, cpipc.ErrConfig
		}
		groups = append(groups, uint32(group))
	}
	return &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: groups}, nil
}

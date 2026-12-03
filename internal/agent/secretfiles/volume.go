// Package secretfiles opens verified node deliveries into private workload files.
package secretfiles

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"syscall"

	"github.com/codename-dev/codename/internal/platform/secretvalue"
)

const maxValue = 120 * 1024

var (
	ErrDelivery = errors.New("secret delivery rejected")
	ErrVolume   = errors.New("secret volume operation failed")
	ErrCompat   = errors.New("secret environment could not be prepared")
)

var keyPattern = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)

type Volume struct {
	mu          sync.Mutex
	root        *os.Root
	path        string
	destination string
	removed     bool
}

// NewVolume prefers host tmpfs. fallback must be an agent-owned private directory.
func NewVolume(destination, fallback string) (*Volume, error) {
	if destination == "" {
		return nil, ErrVolume
	}
	for _, path := range []string{"/dev/shm", "/run"} {
		if isTmpfs(path) {
			if volume, err := openVolume(path, destination); err == nil {
				return volume, nil
			}
		}
	}
	if fallback != "" && filepath.IsAbs(fallback) {
		return openFallback(fallback, destination)
	}
	return nil, ErrVolume
}

func isTmpfs(path string) bool {
	const tmpfsMagic = 0x01021994
	var stat syscall.Statfs_t
	return syscall.Statfs(path, &stat) == nil && stat.Type == tmpfsMagic
}

func openFallback(path, destination string) (*Volume, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		return nil, ErrVolume
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Geteuid() {
		return nil, ErrVolume
	}
	return openVolume(path, destination)
}

func openVolume(parent, destination string) (*Volume, error) {
	path, err := os.MkdirTemp(parent, "codename-secrets-")
	if err != nil {
		return nil, ErrVolume
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		_ = os.Remove(path)
		return nil, ErrVolume
	}
	return &Volume{root: root, path: path, destination: destination}, nil
}

// Path is the private directory to mount read-only at /run/secrets.
func (v *Volume) Path() string { return v.path }

func (v *Volume) Close() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.removed {
		return nil
	}
	var closeErr error
	if v.root != nil {
		closeErr = v.root.Close()
		v.root = nil
	}
	if err := os.RemoveAll(v.path); err != nil {
		return ErrVolume
	}
	v.removed = true
	if closeErr != nil {
		return ErrVolume
	}
	return nil
}

func (v *Volume) write(key string, raw []byte) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.root == nil {
		return ErrVolume
	}
	name := ".secret-" + rand.Text()
	file, err := v.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return ErrVolume
	}
	defer func() { _ = v.root.Remove(name) }()
	_, writeErr := file.Write(raw)
	syncErr := file.Sync()
	closeErr := file.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil || v.root.Rename(name, key) != nil {
		return ErrVolume
	}
	return nil
}

type Entry struct {
	key    string
	compat bool
}

func NewEntry(key string, compat bool) (Entry, error) {
	if !keyPattern.MatchString(key) {
		return Entry{}, ErrDelivery
	}
	return Entry{key: key, compat: compat}, nil
}

func (e Entry) FileEnv() (name, path string, ok bool) {
	if e.key == "" || e.compat {
		return "", "", false
	}
	return e.key + "_FILE", "/run/secrets/" + e.key, true
}

// WithCompatEnv is the workload-side handoff for the read-only entrypoint.
// A callback must consume the environment value synchronously.
func (e Entry) WithCompatEnv(mount *os.Root, use func(string, secretvalue.Value) error) (result error) {
	if e.key == "" || !e.compat || mount == nil || use == nil {
		return ErrCompat
	}
	value, err := readCompat(mount, e.key)
	if err != nil {
		return err
	}
	defer value.Destroy()
	defer func() {
		if recover() != nil {
			result = ErrCompat
		}
	}()
	if use(e.key, value) != nil {
		return ErrCompat
	}
	return nil
}

func readCompat(mount *os.Root, key string) (secretvalue.Value, error) {
	file, err := mount.OpenFile(key, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return secretvalue.Value{}, ErrCompat
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		return secretvalue.Value{}, ErrCompat
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxValue+1))
	defer clear(raw)
	if err != nil || len(raw) == 0 || len(raw) > maxValue || bytes.IndexByte(raw, 0) >= 0 {
		return secretvalue.Value{}, ErrCompat
	}
	return secretvalue.New(raw), nil
}

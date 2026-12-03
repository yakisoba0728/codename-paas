package rest

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/codename-dev/codename/internal/platform/validate"
	"golang.org/x/crypto/ssh"
)

func validSSHFingerprint(value string) bool {
	raw, ok := strings.CutPrefix(value, "SHA256:")
	if !ok || len(raw) != 43 {
		return false
	}
	decoded, err := base64.RawStdEncoding.Strict().DecodeString(raw)
	return err == nil && len(decoded) == sha256.Size
}

type HostPinMismatch struct{ File, Saved, Presented string }

func (e *HostPinMismatch) Error() string {
	return fmt.Sprintf("%s: %s → %s", e.File, e.Saved, e.Presented)
}
func (*HostPinMismatch) Unwrap() error { return ErrSSHHostKey }

func verifySSHHost(ctx context.Context, settings SSHOptions, address, fingerprint string) error {
	if settings.Fingerprint != "" && settings.Fingerprint != fingerprint {
		return ErrSSHHostKey
	}
	root, err := os.OpenRoot(settings.KnownHostDir)
	if err != nil {
		return ErrSSHHostKey
	}
	defer func() { _ = root.Close() }()
	info, err := root.Stat(".")
	if err != nil || info.Mode().Perm()&0o022 != 0 || !validate.OwnedByRootOrUser(info) {
		return ErrSSHHostKey
	}
	name := fmt.Sprintf("ssh-host-%x", sha256.Sum256([]byte(address)))
	saved, err := readHostPin(root, name)
	if err == nil {
		if saved == fingerprint {
			return nil
		}
		if !validSSHFingerprint(saved) {
			return ErrSSHHostKey
		}
		return &HostPinMismatch{File: name, Saved: saved, Presented: fingerprint}
	}
	if !errors.Is(err, os.ErrNotExist) || !approveSSHHost(ctx, settings, address, fingerprint) {
		return ErrSSHHostKey
	}
	return storeHostPin(root, name, fingerprint)
}

func approveSSHHost(ctx context.Context, settings SSHOptions, address, fingerprint string) bool {
	if ctx.Err() != nil {
		return false
	}
	if settings.Fingerprint != "" {
		return true
	}
	return settings.ConfirmHost != nil && settings.ConfirmHost(ctx, address, fingerprint) && ctx.Err() == nil
}

func readHostPin(root *os.Root, name string) (string, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return "", err
	}
	if !privateSSHFile(info) {
		return "", ErrSSHHostKey
	}
	file, err := root.Open(name)
	if err != nil {
		return "", ErrSSHHostKey
	}
	defer func() { _ = file.Close() }()
	data, err := readVerifiedSSHFile(file, info, 64)
	if err != nil {
		return "", ErrSSHHostKey
	}
	return strings.TrimSuffix(string(data), "\n"), nil
}

func storeHostPin(root *os.Root, name, fingerprint string) error {
	file, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, os.ErrExist) {
		if saved, err := readHostPin(root, name); err == nil && saved == fingerprint {
			return nil
		}
		return ErrSSHHostKey
	}
	if err != nil {
		return ErrSSHHostKey
	}
	_, writeErr := io.WriteString(file, fingerprint+"\n")
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		_ = root.Remove(name)
		return ErrSSHHostKey
	}
	return nil
}

func sshIdentity(path string) (ssh.Signer, error) {
	if path == "" || os.IsPathSeparator(path[len(path)-1]) {
		return nil, ErrSSHOptions
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, ErrSSHOptions
	}
	defer func() { _ = root.Close() }()
	name := filepath.Base(path)
	info, err := root.Lstat(name)
	if err != nil || !privateSSHFile(info) {
		return nil, ErrSSHOptions
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, ErrSSHOptions
	}
	defer func() { _ = file.Close() }()
	data, err := readVerifiedSSHFile(file, info, 64<<10)
	defer clear(data)
	if err != nil {
		return nil, ErrSSHOptions
	}
	signer, err := ssh.ParsePrivateKey(data)
	if err != nil {
		return nil, ErrSSHOptions
	}
	return signer, nil
}

func privateSSHFile(info os.FileInfo) bool {
	return info.Mode().IsRegular() && info.Mode().Perm()&0o077 == 0 && validate.OwnedByRootOrUser(info)
}

func readVerifiedSSHFile(file *os.File, before os.FileInfo, limit int64) ([]byte, error) {
	info, err := file.Stat()
	if err != nil || !privateSSHFile(info) || !os.SameFile(before, info) {
		return nil, ErrSSHOptions
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(data)) > limit {
		clear(data)
		return nil, ErrSSHOptions
	}
	return data, nil
}

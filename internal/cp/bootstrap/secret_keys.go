package bootstrap

import (
	"bytes"
	json "encoding/json/v2"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/codename-dev/codename/internal/adapters/secrets"
	secretpolicy "github.com/codename-dev/codename/internal/domain/secrets"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/ports"
)

const recipientsFile = "CODENAME_SECRET_RECIPIENTS_FILE"
const secretMasterFile = "CODENAME_SECRET_MASTER_KEY_FILE"
const wrappedKeysFile = "CODENAME_SECRET_WRAPPED_KEYS_FILE"

var errSecretKeyConfiguration = errors.New("secret key configuration is missing or invalid")

func readSecretKeyFile(path string, limit int64) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errSecretKeyConfiguration
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, errSecretKeyConfiguration
	}
	defer func() { _ = root.Close() }()
	name := filepath.Base(path)
	info, err := root.Lstat(name)
	if err != nil || !validSecretKeyFile(info, limit) {
		return nil, errSecretKeyConfiguration
	}
	file, err := openSecretKeyFile(root, name)
	if err != nil {
		return nil, errSecretKeyConfiguration
	}
	defer func() { _ = file.Close() }()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) || !validSecretKeyFile(opened, limit) {
		return nil, errSecretKeyConfiguration
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(data) == 0 || int64(len(data)) > limit {
		clear(data)
		return nil, errSecretKeyConfiguration
	}
	return data, nil
}

func validSecretKeyFile(info os.FileInfo, limit int64) bool {
	return info.Mode() == 0o400 && validate.OwnedByUser(info) && info.Size() > 0 && info.Size() <= limit
}

func readPublicRecipients(path string) (*secrets.StorageKeyring, error) {
	data, err := readSecretKeyFile(path, 32<<10)
	if err != nil {
		return nil, err
	}
	var recipients map[ports.SecretPurpose]string
	if json.Unmarshal(data, &recipients) != nil || len(recipients) == 0 {
		return nil, errSecretKeyConfiguration
	}
	for purpose := range recipients {
		if !secretpolicy.ValidPurpose(purpose) {
			return nil, errSecretKeyConfiguration
		}
	}
	keys, err := secrets.NewPublicKeyring(recipients)
	if err != nil {
		return nil, errSecretKeyConfiguration
	}
	return keys, nil
}

func readWorkerSecretKeys() (*secrets.StorageKeyring, error) {
	raw, err := readSecretKeyFile(os.Getenv(secretMasterFile), 16<<10)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	master := secretvalue.New(bytes.TrimSpace(raw))
	defer master.Destroy()
	data, err := readSecretKeyFile(os.Getenv(wrappedKeysFile), 1<<20)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	var entries []secrets.WrappedStorageKey
	if json.Unmarshal(data, &entries, json.RejectUnknownMembers(true)) != nil {
		return nil, errSecretKeyConfiguration
	}
	for _, entry := range entries {
		if !secretpolicy.ValidPurpose(entry.Purpose) {
			return nil, errSecretKeyConfiguration
		}
	}
	return secrets.UnlockStorageManifest(master, entries)
}

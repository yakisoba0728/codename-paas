package bootstrap

import (
	"bytes"
	"context"
	json "encoding/json/v2"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/codename-dev/codename/internal/adapters/secrets"
	secretpolicy "github.com/codename-dev/codename/internal/domain/secrets"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/ports"
)

const recipientsFile = "CODENAME_SECRET_RECIPIENTS_FILE"
const secretMasterFile = "CODENAME_SECRET_MASTER_KEY_FILE"
const wrappedKeysFile = "CODENAME_SECRET_KEYS_FILE"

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
	if os.Getenv(wrappedKeysFile) == "" && os.Getenv(wrappedKeysEnv) != "" {
		keys, _, err := keyFiles("/etc/codename", os.Geteuid(), 0).workerKeys()
		return keys, err
	}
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
	entries, err := parseWorkerManifest(data)
	if err != nil {
		return nil, err
	}
	return secrets.UnlockStorageManifest(master, entries)
}

func parseWorkerManifest(data []byte) ([]secrets.WrappedStorageKey, error) {
	type entry struct {
		KeyID   string             `json:"key_id"`
		Wrapped secrets.Ciphertext `json:"wrapped"`
		Active  *bool              `json:"active"`
	}
	var manifest map[ports.SecretPurpose][]entry
	if json.Unmarshal(data, &manifest, json.RejectUnknownMembers(true)) != nil || len(manifest) == 0 {
		return nil, errSecretKeyConfiguration
	}
	var entries []secrets.WrappedStorageKey
	for purpose, keys := range manifest {
		if !secretpolicy.ValidPurpose(purpose) || len(keys) == 0 {
			return nil, errSecretKeyConfiguration
		}
		for _, key := range keys {
			if key.Active == nil {
				return nil, errSecretKeyConfiguration
			}
			entries = append(entries, secrets.WrappedStorageKey{Purpose: purpose, KeyID: key.KeyID, Wrapped: key.Wrapped, Active: *key.Active})
		}
	}
	return entries, nil
}

type workerSecretKeys struct {
	mu      sync.Mutex
	current atomic.Pointer[secrets.StorageKeyring]
	loaded  map[ports.SecretPurpose]ports.SecretKeyIDs
}

// reload publishes a complete keyring before acknowledging its IDs to the API.
func (state *workerSecretKeys) reload(_ context.Context) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
	state.mu.Lock()
	defer state.mu.Unlock()
	keys, err := readWorkerSecretKeys()
	if err != nil {
		state.current.Store(nil)
		return nil, err
	}
	ids := keys.KeyIDs()
	if !preservesWorkerKeys(state.loaded, ids) {
		state.current.Store(nil)
		return nil, errSecretKeyConfiguration
	}
	state.current.Store(keys)
	state.loaded = ids
	return ids, nil
}

func preservesWorkerKeys(previous, next map[ports.SecretPurpose]ports.SecretKeyIDs) bool {
	for purpose, ids := range previous {
		incoming := next[purpose]
		if incoming.Active != ids.Active && !slices.Contains(incoming.Retired, ids.Active) {
			return false
		}
		if slices.ContainsFunc(ids.Retired, func(id string) bool { return !slices.Contains(incoming.Retired, id) }) {
			return false
		}
	}
	return true
}

package bootstrap

import (
	"context"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/codename-dev/codename/internal/adapters/secrets"
	secretpolicy "github.com/codename-dev/codename/internal/domain/secrets"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/ports"
)

const recipientsFile = "CODENAME_SECRET_RECIPIENTS_FILE"
const secretMasterFile = "CODENAME_SECRET_MASTER_KEY_FILE"
const wrappedKeysFile = "CODENAME_SECRET_KEYS_FILE"

var (
	errSecretKeyConfiguration = errors.New("secret key configuration is missing or invalid")
	errSecretKeyPermissions   = errors.New("secret key file ownership or mode is invalid")
)

const (
	masterKeyLimit    = 16 << 10
	recipientKeyLimit = 32 << 10
	manifestKeyLimit  = 1 << 20
	// protectedFileLimit bounds other 0400 recovery and role inputs read with the same checks.
	protectedFileLimit = 2 << 20
)

func readSecretKeyFile(path string, uid int, limit int64) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errSecretKeyConfiguration
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, secretKeyFileError(err)
	}
	defer func() { _ = root.Close() }()
	name := filepath.Base(path)
	info, err := root.Lstat(name)
	if err != nil {
		return nil, secretKeyFileError(err)
	}
	if !validSecretKeyFile(info, uid) {
		return nil, errSecretKeyPermissions
	}
	file, err := openSecretKeyFile(root, name)
	if err != nil {
		return nil, secretKeyFileError(err)
	}
	defer func() { _ = file.Close() }()
	opened, err := file.Stat()
	if err != nil {
		return nil, errSecretKeyConfiguration
	}
	if !validSecretKeyFile(opened, uid) {
		return nil, errSecretKeyPermissions
	}
	if !sameSecretKeyFile(info, opened, limit) {
		return nil, errSecretKeyConfiguration
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(data) == 0 || int64(len(data)) > limit {
		clear(data)
		return nil, errSecretKeyConfiguration
	}
	return data, nil
}

func sameSecretKeyFile(before, opened os.FileInfo, limit int64) bool {
	return os.SameFile(before, opened) && opened.Size() > 0 && opened.Size() <= limit
}

func secretKeyFileError(err error) error {
	if errors.Is(err, os.ErrPermission) {
		return errSecretKeyPermissions
	}
	return errSecretKeyConfiguration
}

func validSecretKeyFile(info os.FileInfo, uid int) bool {
	return info.Mode() == 0o400 && validate.OwnedByUID(info, uid)
}

func readPublicRecipients(path string, allowPartial bool) (*secrets.StorageKeyring, error) {
	data, err := readSecretKeyFile(path, os.Geteuid(), recipientKeyLimit)
	if err != nil {
		return nil, err
	}
	recipients, err := parseSecretRecipients(data, allowPartial)
	if err != nil {
		return nil, err
	}
	return secrets.NewPublicKeyring(recipients)
}

// ParseSecretRecipients decodes the API's purpose-to-public-recipient JSON.
func ParseSecretRecipients(data []byte) (map[ports.SecretPurpose]string, error) {
	return parseSecretRecipients(data, false)
}

func parseSecretRecipients(data []byte, allowPartial bool) (map[ports.SecretPurpose]string, error) {
	var entries map[ports.SecretPurpose]jsontext.Value
	if json.Unmarshal(data, &entries) != nil || len(entries) == 0 {
		return nil, errSecretKeyConfiguration
	}
	recipients := make(map[ports.SecretPurpose]string, len(entries))
	for purpose, value := range entries {
		if !secretpolicy.ValidPurpose(purpose) {
			return nil, errSecretKeyConfiguration
		}
		public, err := parsePublicRecipient(value)
		if err == nil {
			recipients[purpose] = public
		} else if !allowPartial {
			return nil, err
		}
	}
	if len(recipients) == 0 {
		return nil, errSecretKeyConfiguration
	}
	return recipients, nil
}

func parsePublicRecipient(value jsontext.Value) (string, error) {
	var public string
	if json.Unmarshal(value, &public) != nil {
		return "", errSecretKeyConfiguration
	}
	if _, err := secrets.StorageKeyID(public); err != nil {
		return "", errSecretKeyConfiguration
	}
	return public, nil
}

func readWorkerSecretKeys() (*secrets.StorageKeyring, error) {
	files := SecretKeyFiles{Master: os.Getenv(secretMasterFile), Manifest: os.Getenv(wrappedKeysFile), WorkerUID: os.Geteuid()}
	keys, _, _, err := files.readWorker()
	return keys, err
}

// ParseSecretKeyManifest decodes the worker's purpose-to-wrapped-key-list JSON.
func ParseSecretKeyManifest(data []byte) ([]secrets.WrappedStorageKey, error) {
	var manifest map[ports.SecretPurpose][]secrets.WrappedStorageKey
	if json.Unmarshal(data, &manifest, json.RejectUnknownMembers(true)) != nil || len(manifest) == 0 {
		return nil, errSecretKeyConfiguration
	}
	var entries []secrets.WrappedStorageKey
	for purpose, keys := range manifest {
		if !secretpolicy.ValidPurpose(purpose) || len(keys) == 0 {
			return nil, errSecretKeyConfiguration
		}
		for _, key := range keys {
			key.Purpose = purpose
			entries = append(entries, key)
		}
	}
	return entries, nil
}

// MarshalSecretKeyManifest encodes the canonical worker manifest.
func MarshalSecretKeyManifest(entries []secrets.WrappedStorageKey) ([]byte, error) {
	byPurpose := make(map[ports.SecretPurpose][]secrets.WrappedStorageKey)
	for _, entry := range entries {
		byPurpose[entry.Purpose] = append(byPurpose[entry.Purpose], entry)
	}
	return json.Marshal(byPurpose)
}

type workerSecretKeys struct {
	mu      sync.Mutex
	current atomic.Pointer[secrets.StorageKeyring]
	record  func(context.Context, map[ports.SecretPurpose]ports.SecretKeyIDs) error
	loaded  map[ports.SecretPurpose]ports.SecretKeyIDs
}

// reload publishes a complete keyring before acknowledging its IDs to the API.
func (state *workerSecretKeys) reload(ctx context.Context) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
	state.mu.Lock()
	defer state.mu.Unlock()
	keys, err := readWorkerSecretKeys()
	if err != nil {
		return nil, err
	}
	ids := keys.KeyIDs()
	if !preservesWorkerKeys(state.loaded, ids) {
		return nil, errSecretKeyConfiguration
	}
	if state.record != nil && !maps.EqualFunc(state.loaded, ids, func(a, b ports.SecretKeyIDs) bool {
		return a.Active == b.Active && slices.Equal(a.Retired, b.Retired) && slices.Equal(a.Compromised, b.Compromised)
	}) {
		if err := state.record(ctx, ids); err != nil {
			return nil, err
		}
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
		if !preservesKeyIDs(ids.Retired, incoming.Retired) || !preservesKeyIDs(ids.Compromised, incoming.Compromised) {
			return false
		}
	}
	return true
}

func preservesKeyIDs(old, next []string) bool {
	return !slices.ContainsFunc(old, func(id string) bool { return !slices.Contains(next, id) })
}

package bootstrap

import (
	"bytes"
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
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/ports"
)

const recipientsFile = "CODENAME_SECRET_RECIPIENTS_FILE"
const secretMasterFile = "CODENAME_SECRET_MASTER_KEY_FILE"
const wrappedKeysFile = "CODENAME_SECRET_KEYS_FILE"

var (
	errSecretKeyConfiguration = errors.New("secret key configuration is missing or invalid")
	errSecretKeyPermissions   = errors.New("secret key file ownership or mode is invalid")
	errSecretKeyIO            = errors.New("secret key file I/O failed")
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
	root, err := openProtectedInputRoot(filepath.Dir(path))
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
		return nil, secretKeyFileError(err)
	}
	if !validSecretKeyFile(opened, uid) {
		return nil, errSecretKeyPermissions
	}
	if !sameSecretKeyFile(info, opened, limit) {
		return nil, errSecretKeyConfiguration
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		clear(data)
		return nil, secretKeyFileError(err)
	}
	if len(data) == 0 || int64(len(data)) > limit {
		clear(data)
		return nil, errSecretKeyConfiguration
	}
	return data, nil
}

func openProtectedInputRoot(dir string) (*os.Root, error) {
	root, err := os.OpenRoot(dir)
	if err == nil {
		return root, nil
	}
	// OpenRoot can report a non-directory leaf without a syscall error.
	parent, parentErr := os.OpenRoot(filepath.Dir(dir))
	if parentErr != nil {
		return nil, err
	}
	defer func() { _ = parent.Close() }()
	if info, statErr := parent.Stat(filepath.Base(dir)); statErr == nil && !info.IsDir() {
		return nil, os.ErrInvalid
	}
	return nil, err
}

func sameSecretKeyFile(before, opened os.FileInfo, limit int64) bool {
	return os.SameFile(before, opened) && opened.Size() > 0 && opened.Size() <= limit
}

func secretKeyFileError(err error) error {
	switch {
	case errors.Is(err, os.ErrPermission):
		return errSecretKeyPermissions
	case errors.Is(err, os.ErrNotExist), errors.Is(err, os.ErrInvalid), validate.IsPathShapeError(err):
		return errSecretKeyConfiguration
	default:
		return errSecretKeyIO
	}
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

// readWorkerSecretKeys opens each purpose of the worker's key files separately.
// A purpose whose entries are invalid is left out so the others stay usable.
func readWorkerSecretKeys() (*secrets.StorageKeyring, error) {
	files := SecretKeyFiles{Master: os.Getenv(secretMasterFile), Manifest: os.Getenv(wrappedKeysFile), WorkerUID: os.Geteuid()}
	raw, data, err := files.readWorkerFiles()
	defer clear(raw)
	defer clear(data)
	if err != nil {
		return nil, err
	}
	entries, _, err := parseSecretKeyPurposes(data)
	if err != nil {
		return nil, err
	}
	master := secretvalue.New(bytes.TrimSpace(raw))
	defer master.Destroy()
	keys, _, err := secrets.UnlockStoragePurposes(master, entries)
	if err != nil {
		return nil, errSecretKeyConfiguration
	}
	return keys, nil
}

// ParseSecretKeyManifest decodes the worker's purpose-to-wrapped-key-list JSON
// and rejects it unless every purpose's list is valid.
func ParseSecretKeyManifest(data []byte) ([]secrets.WrappedStorageKey, error) {
	entries, failed, err := parseSecretKeyPurposes(data)
	if err != nil || len(entries) == 0 || len(failed) > 0 {
		return nil, errSecretKeyConfiguration
	}
	return entries, nil
}

// parseSecretKeyPurposes decodes each purpose's list separately and returns the
// purposes whose names or lists are invalid. Only a document that is not a JSON
// object fails as a whole.
func parseSecretKeyPurposes(data []byte) ([]secrets.WrappedStorageKey, []ports.SecretPurpose, error) {
	var manifest map[ports.SecretPurpose]jsontext.Value
	if json.Unmarshal(data, &manifest) != nil || manifest == nil {
		return nil, nil, errSecretKeyConfiguration
	}
	var entries []secrets.WrappedStorageKey
	var failed []ports.SecretPurpose
	for purpose, value := range manifest {
		var keys []secrets.WrappedStorageKey
		if !secretpolicy.ValidPurpose(purpose) || json.Unmarshal(value, &keys, json.RejectUnknownMembers(true)) != nil || len(keys) == 0 {
			failed = append(failed, purpose)
			continue
		}
		for _, key := range keys {
			key.Purpose = purpose
			entries = append(entries, key)
		}
	}
	return entries, failed, nil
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
	// record stores changed IDs and returns the purposes that lose stored history.
	record func(context.Context, map[ports.SecretPurpose]ports.SecretKeyIDs) ([]ports.SecretPurpose, error)
	// loaded keeps each purpose's last adopted IDs, which later manifests must preserve.
	loaded map[ports.SecretPurpose]ports.SecretKeyIDs
}

// ids reports the adopted key IDs without reading the key files again.
func (state *workerSecretKeys) ids(context.Context) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
	keys := state.current.Load()
	if keys == nil {
		return map[ports.SecretPurpose]ports.SecretKeyIDs{}, nil
	}
	return keys.KeyIDs(), nil
}

// reload adopts each purpose that opens and keeps its stored history, and drops
// the others. If the files cannot be read or the history cannot be stored, it
// keeps the current keyring.
func (state *workerSecretKeys) reload(ctx context.Context) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
	state.mu.Lock()
	defer state.mu.Unlock()
	keys, err := readWorkerSecretKeys()
	if err != nil {
		return nil, err
	}
	ids := keys.KeyIDs()
	var refused []ports.SecretPurpose
	changed := make(map[ports.SecretPurpose]ports.SecretKeyIDs)
	for purpose, next := range ids {
		previous, known := state.loaded[purpose]
		switch {
		case known && !preservesWorkerKeys(previous, next):
			refused = append(refused, purpose)
		case !known || !sameKeyIDs(previous, next):
			changed[purpose] = next
		}
	}
	if state.record != nil && len(changed) > 0 {
		rejected, err := state.record(ctx, changed)
		if err != nil {
			return nil, err
		}
		refused = append(refused, rejected...)
	}
	for _, purpose := range refused {
		delete(ids, purpose)
	}
	if state.loaded == nil {
		state.loaded = make(map[ports.SecretPurpose]ports.SecretKeyIDs)
	}
	maps.Copy(state.loaded, ids)
	state.current.Store(keys.Without(refused...))
	return ids, nil
}

func sameKeyIDs(a, b ports.SecretKeyIDs) bool {
	return a.Active == b.Active && slices.Equal(a.Retired, b.Retired) && slices.Equal(a.Compromised, b.Compromised)
}

func preservesWorkerKeys(previous, next ports.SecretKeyIDs) bool {
	return (next.Active == previous.Active || slices.Contains(next.Retired, previous.Active)) &&
		preservesKeyIDs(previous.Retired, next.Retired) && preservesKeyIDs(previous.Compromised, next.Compromised)
}

func preservesKeyIDs(old, next []string) bool {
	return !slices.ContainsFunc(old, func(id string) bool { return !slices.Contains(next, id) })
}

package bootstrap

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"os"
	"slices"

	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

// SecretKeyFiles identifies the role-owned files shared by setup, rotation and recovery.
type SecretKeyFiles struct {
	Master, Manifest, Recipients string
	WorkerUID, APIUID            int
}

func (f SecretKeyFiles) readWorker() (*secrets.StorageKeyring, []secrets.WrappedStorageKey, string, error) {
	raw, data, err := f.readWorkerFiles()
	defer clear(raw)
	defer clear(data)
	if err != nil {
		return nil, nil, "", err
	}
	return unlockWorkerManifest(raw, data)
}

// readWorkerFiles reads the master key and manifest with the role file checks.
func (f SecretKeyFiles) readWorkerFiles() ([]byte, []byte, error) {
	raw, masterErr := readSecretKeyFile(f.Master, f.WorkerUID, masterKeyLimit)
	data, manifestErr := readSecretKeyFile(f.Manifest, f.WorkerUID, manifestKeyLimit)
	return raw, data, errors.Join(masterErr, manifestErr)
}

// unlockWorkerManifest opens a manifest whose every purpose is valid with the
// master key and derives the master's public recipient.
func unlockWorkerManifest(rawMaster, manifest []byte) (*secrets.StorageKeyring, []secrets.WrappedStorageKey, string, error) {
	entries, err := ParseSecretKeyManifest(manifest)
	if err != nil {
		return nil, nil, "", err
	}
	master := secretvalue.New(bytes.TrimSpace(rawMaster))
	defer master.Destroy()
	keys, err := secrets.UnlockStorageManifest(master, entries)
	if err != nil {
		return nil, nil, "", err
	}
	public, err := secrets.MasterRecipient(master)
	return keys, entries, public, err
}

// Check validates both roles' files directly against the configured owners and active IDs.
func (f SecretKeyFiles) Check() error {
	_, _, _, _, err := f.check("")
	return err
}

func (f SecretKeyFiles) check(pending ports.SecretPurpose) (*secrets.StorageKeyring, []secrets.WrappedStorageKey, string, map[ports.SecretPurpose]string, error) {
	keys, entries, master, err := f.readWorker()
	if err != nil {
		return nil, nil, "", nil, err
	}
	raw, err := readSecretKeyFile(f.Recipients, f.APIUID, recipientKeyLimit)
	if err != nil {
		return nil, nil, "", nil, err
	}
	recipients, err := ParseSecretRecipients(raw)
	if err != nil || !recipientsMatch(keys, recipients, pending) {
		return nil, nil, "", nil, errSecretKeyConfiguration
	}
	return keys, entries, master, recipients, nil
}

func recipientsMatch(keys *secrets.StorageKeyring, recipients map[ports.SecretPurpose]string, pending ports.SecretPurpose) bool {
	active := keys.ActiveRecipients()
	if maps.Equal(active, recipients) {
		return true
	}
	if len(active) != len(recipients) || !slices.Contains(keys.KeyIDs()[pending].Retired, fingerprint(recipients[pending])) {
		return false
	}
	active[pending] = recipients[pending]
	return maps.Equal(active, recipients)
}

func fingerprint(recipient string) string {
	id, _ := secrets.StorageKeyID(recipient)
	return id
}

func (f SecretKeyFiles) confirm(ctx context.Context, read cpipc.SecretKeyReader, purpose ports.SecretPurpose, active, previous string) error {
	keys, _, _, recipients, err := f.check(purpose)
	if err != nil {
		return err
	}
	ids := keys.KeyIDs()[purpose]
	if ids.Active != active || !slices.Contains(ids.Retired, previous) ||
		(recipients[purpose] != keys.ActiveRecipients()[purpose] && fingerprint(recipients[purpose]) != previous) {
		return cpipc.ErrDenied
	}
	return confirmSecretKey(ctx, read, purpose, active, previous)
}

func configuredSecretKeyFiles(api, worker int) SecretKeyFiles {
	path := func(name, fallback string) string {
		if value := os.Getenv(name); value != "" {
			return value
		}
		return fallback
	}
	return SecretKeyFiles{
		Master:     path(secretMasterFile, "/etc/codename/secret-master.age"),
		Manifest:   path(wrappedKeysFile, "/etc/codename/secret-keys.json"),
		Recipients: path(recipientsFile, "/etc/codename/secret-recipients.json"),
		APIUID:     api, WorkerUID: worker,
	}
}

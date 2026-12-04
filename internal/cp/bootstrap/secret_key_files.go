package bootstrap

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"github.com/codename-dev/codename/internal/adapters/backup"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

const keyFileDirectory = "/etc/codename"

const keyCommandUsage = "usage: codename-server init|keys check --api-uid UID --worker-uid UID [--keys-dir DIR] [--recovery-kit-file PATH]"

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

// configuredSecretKeyFiles names the key files in dir unless the role
// environment points a file elsewhere.
func configuredSecretKeyFiles(dir string, api, worker int) SecretKeyFiles {
	files := secretKeyFilesIn(dir, api, worker)
	for _, file := range []struct {
		path *string
		env  string
	}{{&files.Master, secretMasterFile}, {&files.Manifest, wrappedKeysFile}, {&files.Recipients, recipientsFile}} {
		if value := os.Getenv(file.env); value != "" {
			*file.path = value
		}
	}
	return files
}

func secretKeyFilesIn(dir string, api, worker int) SecretKeyFiles {
	return SecretKeyFiles{
		Master:     filepath.Join(dir, "secret-master.age"),
		Manifest:   filepath.Join(dir, "secret-keys.json"),
		Recipients: filepath.Join(dir, "secret-recipients.json"),
		APIUID:     api, WorkerUID: worker,
	}
}

// newStorageKey wraps a new active purpose key to the installation master.
func newStorageKey(master string, purpose ports.SecretPurpose) (string, secrets.WrappedStorageKey, error) {
	public, wrapped, err := secrets.GenerateStorageKey(master, purpose)
	if err != nil {
		return "", secrets.WrappedStorageKey{}, err
	}
	return public, secrets.WrappedStorageKey{Purpose: purpose, KeyID: fingerprint(public), Wrapped: wrapped, State: secrets.StorageKeyActive}, nil
}

// initialize creates the master key, its recovery kit copy and an active key
// for every purpose. Complete files only gain keys for purposes added later.
func (f SecretKeyFiles) initialize(kit string) error {
	return f.WithLock(func() error {
		if _, entries, master, recipients, err := f.check(""); err == nil {
			return f.addPurposeKeys(master, entries, recipients)
		}
		if !absent(f.Master, f.Manifest, f.Recipients, kit) {
			return errSecretKeyConfiguration
		}
		public, private, err := secrets.GenerateMasterKey()
		if err != nil {
			return err
		}
		defer private.Destroy()
		if err := private.Reveal(func(raw []byte) error {
			if err := publishSecretKeyFile(kit, 0, raw, masterKeyLimit); err != nil {
				return err
			}
			return publishSecretKeyFile(f.Master, f.WorkerUID, raw, masterKeyLimit)
		}); err != nil {
			return err
		}
		return f.addPurposeKeys(public, nil, map[ports.SecretPurpose]string{})
	})
}

// addPurposeKeys gives every purpose without a recipient a new active key and
// publishes the wrapped keys before their recipients.
func (f SecretKeyFiles) addPurposeKeys(master string, entries []secrets.WrappedStorageKey, recipients map[ports.SecretPurpose]string) error {
	existing := len(entries)
	for _, purpose := range ports.SecretPurposes() {
		if recipients[purpose] != "" {
			continue
		}
		public, entry, err := newStorageKey(master, purpose)
		if err != nil {
			return err
		}
		entries, recipients[purpose] = append(entries, entry), public
	}
	if len(entries) == existing {
		return nil
	}
	manifest, err := MarshalSecretKeyManifest(entries)
	if err != nil {
		return err
	}
	if err := publishSecretKeyFile(f.Manifest, f.WorkerUID, manifest, manifestKeyLimit); err != nil {
		return err
	}
	data, err := json.Marshal(recipients)
	if err != nil {
		return err
	}
	return publishSecretKeyFile(f.Recipients, f.APIUID, data, recipientKeyLimit)
}

// backupKeys returns the manifest and recipients after checking them against
// the master key, which the recovery kit holds instead of the backup.
func (f SecretKeyFiles) backupKeys(context.Context) (backup.KeyFiles, error) {
	var files backup.KeyFiles
	err := f.WithLock(func() error {
		if err := f.Check(); err != nil {
			return err
		}
		manifest, err := readSecretKeyFile(f.Manifest, f.WorkerUID, manifestKeyLimit)
		if err != nil {
			return err
		}
		recipients, err := readSecretKeyFile(f.Recipients, f.APIUID, recipientKeyLimit)
		if err != nil {
			clear(manifest)
			return err
		}
		files = backup.KeyFiles{Wrapped: manifest, Recipients: recipients}
		return nil
	})
	return files, err
}

// restoreKeys installs a backup's files with the recovery kit's master key
// after checking that they open and agree. It never replaces existing files.
func (f SecretKeyFiles) restoreKeys(_ context.Context, kit string, files backup.KeyFiles) error {
	rawMaster, err := readSecretKeyFile(kit, 0, masterKeyLimit)
	if err != nil {
		return localKeyRestoreFailure(err)
	}
	defer clear(rawMaster)
	master := secretvalue.New(bytes.TrimSpace(rawMaster))
	defer master.Destroy()
	if _, err := secrets.MasterRecipient(master); err != nil {
		return errcode.New(errcode.REQ006, err)
	}
	entries, err := ParseSecretKeyManifest(files.Wrapped)
	if err != nil {
		return errcode.New(errcode.BACKUP001, err)
	}
	keys, err := secrets.UnlockStorageManifest(master, entries)
	if err != nil {
		return errcode.New(errcode.BACKUP001, err)
	}
	recipients, err := ParseSecretRecipients(files.Recipients)
	if err != nil || !recipientsMatch(keys, recipients, "") {
		return errcode.New(errcode.BACKUP001, errSecretKeyConfiguration)
	}
	err = f.WithLock(func() error {
		for _, path := range []string{f.Master, f.Manifest, f.Recipients} {
			_, err := os.Lstat(path)
			switch {
			case err == nil:
				return errcode.REQ006
			case !errors.Is(err, os.ErrNotExist):
				return localKeyRestoreFailure(err)
			}
		}
		if err := publishRestoredKeyFile(f.Master, f.WorkerUID, rawMaster, masterKeyLimit); err != nil {
			return err
		}
		if err := publishRestoredKeyFile(f.Manifest, f.WorkerUID, files.Wrapped, manifestKeyLimit); err != nil {
			return err
		}
		return publishRestoredKeyFile(f.Recipients, f.APIUID, files.Recipients, recipientKeyLimit)
	})
	if err != nil {
		return localKeyRestoreFailure(err)
	}
	return nil
}

func publishRestoredKeyFile(path string, uid int, data []byte, limit int64) error {
	err := publishSecretKeyFile(path, uid, data, limit)
	if err == nil {
		return nil
	}
	if errors.Is(err, errSecretKeyConfiguration) || errors.Is(err, errSecretKeyPermissions) {
		return errcode.New(errcode.REQ006, err)
	}
	return errcode.New(errcode.PLATFORM001, err)
}

func localKeyRestoreFailure(err error) error {
	if code := errcode.Of(err); errors.Is(err, code) {
		return err
	}
	if errors.Is(err, errSecretKeyConfiguration) || errors.Is(err, errSecretKeyPermissions) ||
		errors.Is(err, errAPIConfiguration) || errors.Is(err, recovery.ErrCheckpoint) ||
		errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) ||
		errors.Is(err, os.ErrInvalid) || validate.IsPathShapeError(err) {
		return errcode.New(errcode.REQ006, err)
	}
	return errcode.New(errcode.PLATFORM001, err)
}

func absent(paths ...string) bool {
	for _, path := range paths {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	return true
}

func runSecretKeyCommand(action string, args []string, output io.Writer) int {
	flags := flag.NewFlagSet(action, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	api := flags.Int("api-uid", 0, "API UID")
	worker := flags.Int("worker-uid", 0, "worker UID")
	dir := flags.String("keys-dir", keyFileDirectory, "root-owned key file directory")
	kit := flags.String("recovery-kit-file", "", "recovery kit copy of the master key")
	if flags.Parse(args) != nil || flags.NArg() != 0 || os.Geteuid() != 0 || !validRoleOwners(*api, *worker) ||
		(action != "init" && action != "check") || (action == "init" && *kit == "") {
		_, _ = fmt.Fprintln(output, keyCommandUsage)
		return 2
	}
	files := configuredSecretKeyFiles(*dir, *api, *worker)
	run := files.Check
	if action == "init" {
		run = func() error { return files.initialize(*kit) }
	}
	if run() != nil {
		_, _ = fmt.Fprintln(output, "control-plane secret key files are missing, insecure, or inconsistent")
		return 1
	}
	_, _ = fmt.Fprintln(output, "control-plane secret key files ready")
	return 0
}

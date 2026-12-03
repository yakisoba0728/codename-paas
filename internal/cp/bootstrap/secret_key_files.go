package bootstrap

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"syscall"

	"github.com/codename-dev/codename/internal/adapters/backup"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/ports"
)

const (
	masterKeyEnv      = "CODENAME_SECRET_MASTER_KEY_FILE"
	wrappedKeysEnv    = "CODENAME_SECRET_WRAPPED_KEYS_FILE"
	recipientKeysEnv  = "CODENAME_SECRET_RECIPIENTS_FILE"
	providerKeysEnv   = "CODENAME_PROVIDER_MATERIAL_RECIPIENTS_FILE"
	maxSecretKeyFiles = 2 << 20
)

var errSecretKeyFiles = errors.New("control-plane secret key files are missing, insecure, or inconsistent")

var secretPurposes = []ports.SecretPurpose{
	"runtime", "build", "registry-pull", "registry-push", "source-key", "webhook",
	"notification", "backup", "provider-cloudflare", "provider-tailscale", "connector", "tailnet-join",
}

type secretKeyFiles struct {
	master, wrapped, recipients string
	workerUID, apiUID           int
}

type wrappedKeyManifest struct {
	Master     string                                       `json:"master_recipient"`
	Active     map[ports.SecretPurpose]string               `json:"active_recipients"`
	Identities map[ports.SecretPurpose][]secrets.Ciphertext `json:"wrapped_identities"`
}

func keyFiles(dir string, worker, api int) secretKeyFiles {
	return secretKeyFiles{
		master:     configuredSecretPath(masterKeyEnv, filepath.Join(dir, "secret-master-key")),
		wrapped:    configuredSecretPath(wrappedKeysEnv, filepath.Join(dir, "secret-wrapped-keys.json")),
		recipients: configuredSecretPath(recipientKeysEnv, filepath.Join(dir, "secret-recipients.json")),
		workerUID:  worker, apiUID: api,
	}
}

func configuredSecretPath(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func readKeyFile(path string, uid int) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || uid < 0 {
		return nil, errSecretKeyFiles
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, errors.Join(errSecretKeyFiles, err)
	}
	defer func() { _ = root.Close() }()
	file, err := root.OpenFile(filepath.Base(path), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errors.Join(errSecretKeyFiles, err)
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || info.Mode() != 0o400 || info.Size() < 1 || info.Size() > maxSecretKeyFiles {
		return nil, errSecretKeyFiles
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int64(stat.Uid) != int64(uid) || stat.Nlink != 1 {
		return nil, errSecretKeyFiles
	}
	data, err := io.ReadAll(io.LimitReader(file, maxSecretKeyFiles+1))
	if err != nil || len(data) == 0 || len(data) > maxSecretKeyFiles {
		clear(data)
		return nil, errSecretKeyFiles
	}
	return data, nil
}

func (f secretKeyFiles) workerKeys() (*secrets.StorageKeyring, wrappedKeyManifest, error) {
	var manifest wrappedKeyManifest
	master, err := readKeyFile(f.master, f.workerUID)
	if err != nil {
		return nil, manifest, err
	}
	defer clear(master)
	wrapped, err := readKeyFile(f.wrapped, f.workerUID)
	if err != nil {
		return nil, manifest, err
	}
	if json.Unmarshal(wrapped, &manifest) != nil || manifest.Master == "" || len(manifest.Active) == 0 {
		return nil, manifest, errSecretKeyFiles
	}
	keys, err := unlockKeyManifest(master, manifest)
	return keys, manifest, err
}

func unlockKeyManifest(master []byte, manifest wrappedKeyManifest) (*secrets.StorageKeyring, error) {
	keys, err := secrets.NewPublicKeyring(manifest.Active)
	if err != nil {
		return nil, err
	}
	value := secretvalue.New(master)
	defer value.Destroy()
	keys, err = keys.Unlock(value, manifest.Identities)
	if err != nil {
		return nil, err
	}
	return keys, keys.CheckActive()
}

func readRecipients(path string, owner int) (map[ports.SecretPurpose]string, error) {
	var recipients map[ports.SecretPurpose]string
	raw, err := readKeyFile(path, owner)
	if err != nil || json.Unmarshal(raw, &recipients) != nil || len(recipients) == 0 {
		return nil, errSecretKeyFiles
	}
	if _, err := secrets.NewPublicKeyring(recipients); err != nil {
		return nil, errSecretKeyFiles
	}
	return recipients, nil
}

func (f secretKeyFiles) check() (wrappedKeyManifest, error) {
	_, manifest, err := f.workerKeys()
	if err != nil {
		return manifest, err
	}
	recipients, err := readRecipients(f.recipients, f.apiUID)
	if err != nil || !maps.Equal(recipients, manifest.Active) {
		return manifest, errSecretKeyFiles
	}
	return manifest, checkProviderRecipients(f.recipients, f.apiUID, recipients)
}

func checkProviderRecipients(path string, uid int, active map[ports.SecretPurpose]string) error {
	providerPath := os.Getenv(providerKeysEnv)
	if providerPath == "" || providerPath == path {
		return nil
	}
	provider, err := readRecipients(providerPath, uid)
	if err != nil {
		return err
	}
	for _, purpose := range []ports.SecretPurpose{"connector", "tailnet-join"} {
		if provider[purpose] == "" || provider[purpose] != active[purpose] {
			return errSecretKeyFiles
		}
	}
	return nil
}

func (m *wrappedKeyManifest) add(purpose ports.SecretPurpose) error {
	public, identity, err := secrets.GenerateStorageKey(m.Master, purpose)
	if err != nil {
		return err
	}
	m.Active[purpose] = public
	m.Identities[purpose] = append(m.Identities[purpose], identity)
	return nil
}

func (f secretKeyFiles) initialize(kit string) error {
	if manifest, err := f.check(); err == nil {
		return f.addMissingPurposes(manifest)
	}
	for _, path := range []string{f.master, f.wrapped, f.recipients, kit} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return errSecretKeyFiles
		}
	}
	public, master, err := secrets.GenerateMasterKey()
	if err != nil {
		return err
	}
	defer master.Destroy()
	manifest := wrappedKeyManifest{Master: public, Active: map[ports.SecretPurpose]string{}, Identities: map[ports.SecretPurpose][]secrets.Ciphertext{}}
	for _, purpose := range secretPurposes {
		if err := manifest.add(purpose); err != nil {
			return err
		}
	}
	if err := master.Reveal(func(raw []byte) error {
		if err := writeKeyFile(kit, 0, raw, false); err != nil {
			return err
		}
		return writeKeyFile(f.master, f.workerUID, raw, false)
	}); err != nil {
		return err
	}
	return f.publish(manifest, false)
}

func (f secretKeyFiles) addMissingPurposes(manifest wrappedKeyManifest) error {
	changed := false
	for _, purpose := range secretPurposes {
		if manifest.Active[purpose] == "" {
			if err := manifest.add(purpose); err != nil {
				return err
			}
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return f.publish(manifest, true)
}

func (f secretKeyFiles) rotate(purpose ports.SecretPurpose) error {
	manifest, err := f.check()
	if err != nil || manifest.Active[purpose] == "" {
		return errSecretKeyFiles
	}
	if err := manifest.add(purpose); err != nil {
		return err
	}
	return f.publish(manifest, true)
}

func (f secretKeyFiles) publish(manifest wrappedKeyManifest, replace bool) error {
	wrapped, err := json.Marshal(manifest)
	if err != nil {
		return err
	}
	recipients, err := json.Marshal(manifest.Active)
	if err != nil {
		return err
	}
	// A new recipient is published only after its wrapped private key is durable.
	if err := writeKeyFile(f.wrapped, f.workerUID, wrapped, replace); err != nil {
		return err
	}
	providerPath := os.Getenv(providerKeysEnv)
	if providerPath != "" && providerPath != f.recipients {
		if err := writeKeyFile(providerPath, f.apiUID, recipients, replace); err != nil {
			return err
		}
	}
	return writeKeyFile(f.recipients, f.apiUID, recipients, replace)
}

func writeKeyFile(path string, uid int, raw []byte, replace bool) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || len(raw) > maxSecretKeyFiles {
		return errSecretKeyFiles
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	info, err := root.Stat(".")
	if err != nil || info.Mode().Perm()&0o022 != 0 {
		return errSecretKeyFiles
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 {
		return errSecretKeyFiles
	}
	return publishKeyFile(root, filepath.Base(path), uid, raw, replace)
}

func publishKeyFile(root *os.Root, name string, uid int, raw []byte, replace bool) error {
	temp := ".secret-key-" + rand.Text()
	file, err := root.OpenFile(temp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = root.Remove(temp) }()
	if err := writeKeyContents(file, uid, raw); err != nil {
		return err
	}
	if replace {
		err = root.Rename(temp, name)
	} else {
		err = root.Link(temp, name)
		if err == nil {
			err = root.Remove(temp)
		}
	}
	if err != nil {
		return err
	}
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

func writeKeyContents(file *os.File, uid int, raw []byte) error {
	defer func() { _ = file.Close() }()
	if _, err := io.Copy(file, bytes.NewReader(raw)); err != nil {
		return err
	}
	if err := file.Chown(uid, -1); err != nil {
		return err
	}
	if err := file.Chmod(0o400); err != nil {
		return err
	}
	return file.Sync()
}

// backupKeys collects only the two approved files after the backup dump.
func (f secretKeyFiles) backupKeys(_ context.Context) (backup.KeyFiles, error) {
	wrapped, err := readKeyFile(f.wrapped, f.workerUID)
	if err != nil {
		return backup.KeyFiles{}, err
	}
	recipients, err := readKeyFile(f.recipients, f.apiUID)
	if err != nil {
		return backup.KeyFiles{}, err
	}
	if _, err := parseKeyBackup(wrapped, recipients); err != nil {
		return backup.KeyFiles{}, err
	}
	return backup.KeyFiles{Wrapped: wrapped, Recipients: recipients}, nil
}

func parseKeyBackup(wrapped, recipients []byte) (wrappedKeyManifest, error) {
	var manifest wrappedKeyManifest
	var active map[ports.SecretPurpose]string
	if json.Unmarshal(wrapped, &manifest) != nil || json.Unmarshal(recipients, &active) != nil ||
		len(active) == 0 || !maps.Equal(manifest.Active, active) {
		return wrappedKeyManifest{}, errSecretKeyFiles
	}
	return manifest, nil
}

func (f secretKeyFiles) restoreKeys(_ context.Context, kit string, keys backup.KeyFiles) error {
	manifest, err := parseKeyBackup(keys.Wrapped, keys.Recipients)
	if err != nil {
		return err
	}
	master, err := readKeyFile(kit, 0)
	if err != nil {
		return err
	}
	defer clear(master)
	if _, err := unlockKeyManifest(master, manifest); err != nil {
		return err
	}
	if err := writeKeyFile(f.master, f.workerUID, master, false); err != nil {
		return err
	}
	if err := writeKeyFile(f.wrapped, f.workerUID, keys.Wrapped, false); err != nil {
		return err
	}
	return writeKeyFile(f.recipients, f.apiUID, keys.Recipients, false)
}

func runSecretKeyCommand(action string, args []string, output io.Writer) int {
	flags := flag.NewFlagSet(action, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	api := flags.Int("api-uid", 0, "API UID")
	worker := flags.Int("worker-uid", 0, "worker UID")
	dir := flags.String("keys-dir", "/etc/codename", "root-owned key file directory")
	kit := flags.String("recovery-kit-file", "", "local recovery kit master key file")
	purpose := flags.String("purpose", "", "secret purpose to rotate")
	if flags.Parse(args) != nil || flags.NArg() != 0 || os.Geteuid() != 0 || *api <= 0 || *worker <= 0 || *api == *worker {
		_, _ = fmt.Fprintln(output, errSecretKeyFiles)
		return 2
	}
	files := keyFiles(*dir, *worker, *api)
	var err error
	switch action {
	case "init":
		err = files.initialize(*kit)
	case "check":
		_, err = files.check()
	case "rotate":
		err = files.rotate(ports.SecretPurpose(*purpose))
	default:
		return 2
	}
	if err != nil {
		_, _ = fmt.Fprintln(output, errSecretKeyFiles)
		return 1
	}
	_, _ = fmt.Fprintln(output, "control-plane secret key files ready")
	return 0
}

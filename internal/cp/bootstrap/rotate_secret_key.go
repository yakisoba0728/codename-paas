package bootstrap

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"

	"github.com/codename-dev/codename/internal/adapters/secrets"
	secretpolicy "github.com/codename-dev/codename/internal/domain/secrets"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

const rotateKeyUsage = "usage: codename-server install rotate-secret-key --purpose NAME --api-uid UID --worker-uid UID [--compromised]"

func runRotateSecretKey(ctx context.Context, args []string, output io.Writer) int {
	flags := flag.NewFlagSet("install rotate-secret-key", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	purposeFlag := flags.String("purpose", "", "secret purpose")
	api := flags.Int("api-uid", 0, "API UID")
	compromised := flags.Bool("compromised", false, "reject new writes with the retired key")
	worker := flags.Int("worker-uid", 0, "worker UID")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || os.Geteuid() != 0 ||
		!validRoleOwners(*api, *worker) || !secretpolicy.ValidPurpose(ports.SecretPurpose(*purposeFlag)) {
		_, _ = fmt.Fprintln(output, rotateKeyUsage)
		return 2
	}
	files := configuredSecretKeyFiles(*api, *worker)
	active, retired, err := files.Rotate(ctx, ports.SecretPurpose(*purposeFlag), *compromised)
	if err != nil {
		_, _ = fmt.Fprintln(output, "secret key rotation incomplete")
		return 1
	}
	if *compromised {
		_, _ = fmt.Fprintf(output, "worker confirmed rotation; verify the API transition with install confirm-secret-key --compromised --purpose %s --active-key-id %s --retired-key-id %s --api-uid %d --worker-uid %d\n",
			*purposeFlag, active, retired, *api, *worker)
	} else {
		_, _ = fmt.Fprintln(output, "secret key rotation confirmed")
	}
	return 0
}

func validRoleOwners(api, worker int) bool {
	return api > 0 && worker > 0 && api != worker && uint64(api) < 1<<32-1 && uint64(worker) < 1<<32-1
}

// Rotate stages the wrapped key and publishes its recipient after authenticated worker confirmation.
func (f SecretKeyFiles) Rotate(ctx context.Context, purpose ports.SecretPurpose, compromised bool) (active, retired string, err error) {
	err = f.WithLock(func() error {
		var rotateErr error
		active, retired, rotateErr = f.rotate(ctx, purpose, compromised, f.workerKeys(reloadWorkerKeyIDs))
		return rotateErr
	})
	return active, retired, err
}

func (f SecretKeyFiles) rotate(ctx context.Context, purpose ports.SecretPurpose, compromised bool, read cpipc.SecretKeyReader) (string, string, error) {
	keys, entries, master, recipients, err := f.check(purpose)
	if err != nil {
		return "", "", err
	}
	if !secretpolicy.ValidPurpose(purpose) || recipients[purpose] == "" {
		return "", "", errSecretKeyConfiguration
	}
	previous := fingerprint(recipients[purpose])
	next := keys.ActiveRecipients()[purpose]
	active := keys.ActiveKeyIDs()[purpose]
	if active == previous {
		next, active, err = f.stageRotation(master, purpose, entries, compromised)
		if err != nil {
			return "", "", err
		}
	} else if slices.Contains(keys.KeyIDs()[purpose].Compromised, previous) != compromised {
		return "", "", errSecretKeyConfiguration
	}
	read = checkCompromisedTransition(read, purpose, previous, compromised, false)
	if err := confirmSecretKey(ctx, read, purpose, active, previous); err != nil {
		return "", "", err
	}
	recipients[purpose] = next
	data, err := json.Marshal(recipients)
	if err != nil {
		return "", "", err
	}
	return active, previous, publishSecretKeyFile(f.Recipients, f.APIUID, data, recipientKeyLimit)
}

func (f SecretKeyFiles) stageRotation(master string, purpose ports.SecretPurpose, entries []secrets.WrappedStorageKey, compromised bool) (string, string, error) {
	next, wrapped, err := secrets.GenerateStorageKey(master, purpose)
	if err != nil {
		return "", "", err
	}
	active := fingerprint(next)
	retired := secrets.StorageKeyRetired
	if compromised {
		retired = secrets.StorageKeyCompromised
	}
	for i := range entries {
		if entries[i].Purpose == purpose && entries[i].State == secrets.StorageKeyActive {
			entries[i].State = retired
		}
	}
	entries = append(entries, secrets.WrappedStorageKey{Purpose: purpose, KeyID: active, Wrapped: wrapped, State: secrets.StorageKeyActive})
	data, err := MarshalSecretKeyManifest(entries)
	if err != nil {
		return "", "", err
	}
	return next, active, publishSecretKeyFile(f.Manifest, f.WorkerUID, data, manifestKeyLimit)
}

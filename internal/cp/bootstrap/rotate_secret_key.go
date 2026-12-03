package bootstrap

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/codename-dev/codename/internal/adapters/secrets"
	secretpolicy "github.com/codename-dev/codename/internal/domain/secrets"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

const rotateKeyUsage = "usage: codename-server install rotate-secret-key --purpose NAME --api-uid UID --worker-uid UID"

func runRotateSecretKey(ctx context.Context, args []string, output io.Writer) int {
	flags := flag.NewFlagSet("install rotate-secret-key", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	purposeFlag := flags.String("purpose", "", "secret purpose")
	api := flags.Int("api-uid", 0, "API UID")
	worker := flags.Int("worker-uid", 0, "worker UID")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || os.Geteuid() != 0 ||
		!validRoleOwners(*api, *worker) || !secretpolicy.ValidPurpose(ports.SecretPurpose(*purposeFlag)) {
		_, _ = fmt.Fprintln(output, rotateKeyUsage)
		return 2
	}
	files := configuredSecretKeyFiles(*api, *worker)
	if err := files.Rotate(ctx, ports.SecretPurpose(*purposeFlag)); err != nil {
		_, _ = fmt.Fprintln(output, "secret key rotation incomplete")
		return 1
	}
	_, _ = fmt.Fprintln(output, "secret key rotation confirmed")
	return 0
}

func validRoleOwners(api, worker int) bool {
	return api > 0 && worker > 0 && api != worker && uint64(api) < 1<<32-1 && uint64(worker) < 1<<32-1
}

// Rotate stages the wrapped key and publishes its recipient after authenticated worker confirmation.
func (f SecretKeyFiles) Rotate(ctx context.Context, purpose ports.SecretPurpose) error {
	return f.WithLock(func() error {
		return f.rotate(ctx, purpose, f.workerKeyReader())
	})
}

func (f SecretKeyFiles) rotate(ctx context.Context, purpose ports.SecretPurpose, read cpipc.SecretKeyReader) error {
	keys, entries, master, recipients, err := f.check(purpose)
	if err != nil {
		return err
	}
	if !secretpolicy.ValidPurpose(purpose) || recipients[purpose] == "" {
		return errSecretKeyConfiguration
	}
	previous := fingerprint(recipients[purpose])
	next := keys.ActiveRecipients()[purpose]
	active := keys.ActiveKeyIDs()[purpose]
	if active == previous {
		next, active, err = f.stageRotation(master, purpose, entries)
		if err != nil {
			return err
		}
	}
	if err := confirmSecretKey(ctx, read, purpose, active, previous); err != nil {
		return err
	}
	recipients[purpose] = next
	data, err := json.Marshal(recipients)
	if err != nil {
		return err
	}
	return publishSecretKeyFile(f.Recipients, f.APIUID, data, recipientKeyLimit)
}

func (f SecretKeyFiles) stageRotation(master string, purpose ports.SecretPurpose, entries []secrets.WrappedStorageKey) (string, string, error) {
	next, wrapped, err := secrets.GenerateStorageKey(master, purpose)
	if err != nil {
		return "", "", err
	}
	active := fingerprint(next)
	for i := range entries {
		if entries[i].Purpose == purpose {
			entries[i].Active = false
		}
	}
	entries = append(entries, secrets.WrappedStorageKey{Purpose: purpose, KeyID: active, Wrapped: wrapped, Active: true})
	data, err := MarshalSecretKeyManifest(entries)
	if err != nil {
		return "", "", err
	}
	return next, active, publishSecretKeyFile(f.Manifest, f.WorkerUID, data, manifestKeyLimit)
}

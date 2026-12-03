package bootstrap

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strconv"

	"github.com/codename-dev/codename/internal/adapters/secrets"
	secretpolicy "github.com/codename-dev/codename/internal/domain/secrets"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

const rotateKeyConfirmUsage = "usage: codename-server install confirm-secret-key --purpose NAME --active-key-id SHA256 --retired-key-id SHA256 [--api-uid UID --worker-uid UID]"

func runConfirmSecretKey(ctx context.Context, args []string, output io.Writer) int {
	flags := flag.NewFlagSet("install confirm-secret-key", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	purpose := flags.String("purpose", "", "secret purpose")
	active := flags.String("active-key-id", "", "new active key ID")
	previous := flags.String("retired-key-id", "", "previous key ID")
	api := flags.Int("api-uid", 0, "API UID for local root confirmation")
	worker := flags.Int("worker-uid", 0, "worker UID for local root confirmation")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 ||
		!secretpolicy.ValidPurpose(ports.SecretPurpose(*purpose)) || !validFingerprint(*active) || !validFingerprint(*previous) || *active == *previous {
		_, _ = fmt.Fprintln(output, rotateKeyConfirmUsage)
		return 2
	}
	if confirmConfiguredSecretKey(ctx, *api, *worker, ports.SecretPurpose(*purpose), *active, *previous) != nil {
		_, _ = fmt.Fprintln(output, "worker did not confirm the active and retired key IDs")
		return 1
	}
	_, _ = fmt.Fprintln(output, "worker confirmed the active and retired key IDs")
	return 0
}

func validFingerprint(id string) bool {
	_, err := hex.DecodeString(id)
	return len(id) == 64 && err == nil
}

func confirmConfiguredSecretKey(ctx context.Context, api, worker int, purpose ports.SecretPurpose, active, previous string) error {
	if os.Geteuid() == 0 {
		if !validRoleOwners(api, worker) {
			return cpipc.ErrConfig
		}
		files := configuredSecretKeyFiles(api, worker)
		return files.WithLock(func() error {
			return files.confirm(ctx, files.workerKeyReader(), purpose, active, previous)
		})
	}
	_, read, err := configuredRegistryInspector()
	if err != nil {
		return err
	}
	return confirmSecretKey(ctx, read, purpose, active, previous)
}

func runReadSecretKeyIDs(ctx context.Context, args []string, output io.Writer) int {
	if len(args) != 2 || os.Geteuid() == 0 {
		return 2
	}
	uid, err := strconv.ParseUint(args[1], 10, 32)
	if err != nil {
		return 2
	}
	read, err := cpipc.NewSecretKeyReader(cpipc.Endpoint{Path: args[0], PeerUID: uint32(uid)})
	if err != nil {
		return 1
	}
	ids, err := read(ctx)
	if err != nil || json.NewEncoder(output).Encode(ids) != nil {
		return 1
	}
	return 0
}

func confirmSecretKey(ctx context.Context, read cpipc.SecretKeyReader, purpose ports.SecretPurpose, active, previous string) error {
	if read == nil {
		return cpipc.ErrUnavailable
	}
	keys, err := read(ctx)
	if err != nil {
		return err
	}
	if ids := keys[purpose]; ids.Active != active || !slices.Contains(ids.Retired, previous) {
		return cpipc.ErrDenied
	}
	return nil
}

func runSecretKeyStatus(ctx context.Context, args []string, output io.Writer) int {
	if len(args) != 1 || args[0] != "--secret-keys" {
		_, _ = fmt.Fprintln(output, "usage: codename-server status --secret-keys")
		return 2
	}
	keys, err := readPublicRecipients(os.Getenv(recipientsFile), true)
	if err != nil {
		_, _ = fmt.Fprintln(output, "secret recipients file is missing or invalid")
		return 1
	}
	_, read, _ := configuredRegistryInspector()
	agreement := recipientAgreement{read: func() (*secrets.StorageKeyring, error) { return keys, nil }, worker: read}
	states := agreement.compare(ctx).states
	code := 0
	for _, purpose := range slices.Sorted(maps.Keys(states)) {
		state := states[purpose]
		_, _ = fmt.Fprintln(output, purpose, state)
		if state != recipientActive && state != recipientRetired {
			code = 1
		}
	}
	return code
}

package bootstrap

import (
	"context"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"

	"github.com/codename-dev/codename/internal/adapters/secrets"
	secretpolicy "github.com/codename-dev/codename/internal/domain/secrets"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

const rotateKeyConfirmUsage = "usage: codename-server install confirm-secret-key --purpose NAME --active-key-id SHA256 --retired-key-id SHA256"

func runConfirmSecretKey(ctx context.Context, args []string, output io.Writer) int {
	flags := flag.NewFlagSet("install confirm-secret-key", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	purpose := flags.String("purpose", "", "secret purpose")
	active := flags.String("active-key-id", "", "new active key ID")
	previous := flags.String("retired-key-id", "", "previous key ID")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 ||
		!secretpolicy.ValidPurpose(ports.SecretPurpose(*purpose)) || len(*active) != 64 || len(*previous) != 64 || *active == *previous {
		_, _ = fmt.Fprintln(output, rotateKeyConfirmUsage)
		return 2
	}
	_, read, err := configuredRegistryInspector()
	if err != nil || confirmSecretKey(ctx, read, ports.SecretPurpose(*purpose), *active, *previous) != nil {
		_, _ = fmt.Fprintln(output, "worker did not confirm the active and retired key IDs")
		return 1
	}
	_, _ = fmt.Fprintln(output, "worker confirmed the active and retired key IDs")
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
	keys, err := readPublicRecipients(os.Getenv(recipientsFile))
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

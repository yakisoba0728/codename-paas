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
	"github.com/codename-dev/codename/internal/cp/local/roleexec"
	secretpolicy "github.com/codename-dev/codename/internal/domain/secrets"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

const rotateKeyConfirmUsage = "usage: codename-server install confirm-secret-key --purpose NAME --active-key-id SHA256 --retired-key-id SHA256 [--api-uid UID --worker-uid UID] [--compromised]"

func runConfirmSecretKey(ctx context.Context, args []string, output io.Writer) int {
	flags := flag.NewFlagSet("install confirm-secret-key", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	purpose := flags.String("purpose", "", "secret purpose")
	active := flags.String("active-key-id", "", "new active key ID")
	previous := flags.String("retired-key-id", "", "previous key ID")
	api := flags.Int("api-uid", 0, "API UID for local root confirmation")
	compromised := flags.Bool("compromised", false, "require API recipient transition after a compromised rotation")
	worker := flags.Int("worker-uid", 0, "worker UID for local root confirmation")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 ||
		!secretpolicy.ValidPurpose(ports.SecretPurpose(*purpose)) || !validFingerprint(*active) || !validFingerprint(*previous) || *active == *previous {
		_, _ = fmt.Fprintln(output, rotateKeyConfirmUsage)
		return 2
	}
	if confirmConfiguredSecretKey(ctx, *api, *worker, ports.SecretPurpose(*purpose), *active, *previous, *compromised) != nil {
		_, _ = fmt.Fprintln(output, "key transition was not confirmed")
		return 1
	}
	_, _ = fmt.Fprintln(output, "key transition confirmed")
	return 0
}

func validFingerprint(id string) bool {
	_, err := hex.DecodeString(id)
	return len(id) == 64 && err == nil
}

func confirmConfiguredSecretKey(ctx context.Context, api, worker int, purpose ports.SecretPurpose, active, previous string, compromised bool) error {
	if os.Geteuid() == 0 {
		if !validRoleOwners(api, worker) {
			return cpipc.ErrConfig
		}
		files := configuredSecretKeyFiles(secretKeyDirectory, api, worker)
		return files.WithLock(func() error {
			return files.confirm(ctx, checkCompromisedTransition(files.workerKeys(readWorkerKeyIDs), purpose, previous, compromised, true), purpose, active, previous)
		})
	}
	read, err := configuredSecretKeyReader()
	if err != nil {
		return err
	}
	return confirmSecretKey(ctx, checkCompromisedTransition(read, purpose, previous, compromised, true), purpose, active, previous)
}

// checkCompromisedTransition denies a worker read that lacks the requested
// compromised mark, or that shows the mark before the API adopted the new key.
func checkCompromisedTransition(read cpipc.SecretKeyReader, purpose ports.SecretPurpose, previous string, requireCompromised, awaitAPI bool) cpipc.SecretKeyReader {
	if read == nil {
		return nil
	}
	return func(ctx context.Context) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
		keys, err := read(ctx)
		if err != nil {
			return nil, err
		}
		ids := keys[purpose]
		marked := slices.Contains(ids.Compromised, previous)
		if (requireCompromised && !marked) || (awaitAPI && marked && !ids.APIConfirmed) {
			return nil, cpipc.ErrDenied
		}
		return keys, nil
	}
}

const (
	readWorkerKeyIDs   = "read-secret-key-ids"
	reloadWorkerKeyIDs = "reload-secret-key-ids"
)

// workerKeys reads the worker's key IDs over role IPC, which admits only the
// API UID, by running one helper command of this binary as that UID. The
// reload command makes the worker reread its key files first.
func (f SecretKeyFiles) workerKeys(command string) cpipc.SecretKeyReader {
	return func(ctx context.Context) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
		path := os.Getenv("CODENAME_REGISTRY_INSPECTION_SOCKET")
		if path == "" {
			path = "/run/codename/registry-inspection/worker.sock"
		}
		output, err := roleexec.Run(ctx, f.APIUID, []string{"install", command, path, strconv.Itoa(f.WorkerUID)})
		if err != nil {
			return nil, cpipc.ErrUnavailable
		}
		var ids map[ports.SecretPurpose]ports.SecretKeyIDs
		if json.Unmarshal(output, &ids) != nil {
			return nil, cpipc.ErrUnavailable
		}
		return ids, nil
	}
}

// runWorkerKeyIDs is the helper that workerKeys runs as the API UID.
func runWorkerKeyIDs(ctx context.Context, command string, args []string, output io.Writer) int {
	if len(args) != 2 || os.Geteuid() == 0 {
		return 2
	}
	uid, err := strconv.ParseUint(args[1], 10, 32)
	if err != nil {
		return 2
	}
	connect := cpipc.NewSecretKeyReader
	if command == reloadWorkerKeyIDs {
		connect = cpipc.NewSecretKeyReloader
	}
	read, err := connect(cpipc.Endpoint{Path: args[0], PeerUID: uint32(uid)})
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
	read, _ := configuredSecretKeyReader()
	agreement := recipientAgreement{read: func() (*secrets.StorageKeyring, error) { return keys, nil }, worker: func(ctx context.Context, _ map[ports.SecretPurpose]string) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
		if read == nil {
			return nil, cpipc.ErrUnavailable
		}
		return read(ctx)
	}}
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

//go:build linux

package bootstrap

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

const restoreTrustUsage = "usage: codename-server restore continue --previous-cp-stopped --recovery-key <file> --node-ca <file> --work-key <file>"

const restoreUsage = "usage: codename-server restore status|continue [--recovery-kit <file> --checkpoint-head <sequence:generation:digest>]|exclude <target> --reason <reason>|handover <provider target> --reason <reason>|unlock --recovery-key <file> | restore --from <archive digest> --recovery-kit <file>"

type restoreCommand struct {
	verb, reason string
	ref          recovery.TargetRef
	replay       restoreReplayOptions
}

func parseRestoreCommand(args []string) (restoreCommand, error) {
	if len(args) == 1 && args[0] == "status" {
		return restoreCommand{verb: args[0]}, nil
	}
	if len(args) > 0 && args[0] == "continue" {
		replay, err := parseRestoreReplay(args[1:])
		return restoreCommand{verb: args[0], replay: replay}, err
	}
	if len(args) != 4 || (args[0] != "exclude" && args[0] != "handover") || args[2] != "--reason" {
		return restoreCommand{}, errUsage
	}
	ref, err := recovery.ParseTargetRef(args[1])
	if err != nil {
		return restoreCommand{}, err
	}
	// Only a provider reissue can be closed by manual handover (D-057 correction).
	if args[0] == "handover" && ref.Kind != recovery.ProviderTarget {
		return restoreCommand{}, errUsage
	}
	return restoreCommand{verb: args[0], ref: ref, reason: args[3]}, nil
}

func localRoot() bool { return os.Getuid() == 0 && os.Geteuid() == 0 }

func runRestoreCommand(ctx context.Context, args []string, output io.Writer) int {
	if !localRoot() {
		if len(args) > 0 && strings.HasPrefix(args[0], "--") {
			return reportCheckpointError(output, errcode.REQ006)
		}
		_, _ = fmt.Fprintln(output, "restore requires the local root operator")
		return 2
	}
	if len(args) == 0 {
		_, _ = fmt.Fprintln(output, restoreUsage)
		return 2
	}
	if args[0] == "unlock" || (args[0] == "continue" && slices.ContainsFunc(args[1:], isRestoreFenceFlag)) {
		return runRestoreTrustCommand(ctx, args, output)
	}
	if strings.HasPrefix(args[0], "--") {
		return runRestoreStart(ctx, args, output)
	}
	cmd, err := parseRestoreCommand(args)
	if err != nil {
		_, _ = fmt.Fprintln(output, restoreUsage)
		return 2
	}
	return withLocalRestore(ctx, output, func(ctx context.Context, store *postgres.Store, service *postgres.RecoveryStore, id work.ID) error {
		switch cmd.verb {
		case "exclude":
			return service.Exclude(ctx, id, cmd.ref, cmd.reason)
		case "handover":
			return service.HandOver(ctx, id, cmd.ref, cmd.reason)
		case "status":
			return writeRestoreStatus(output, service, ctx, id)
		case "continue":
			return continueLocalRestore(ctx, store, service, id, cmd.replay, output)
		default:
			return errUsage
		}
	})
}

type restoreLocalAction func(context.Context, *postgres.Store, *postgres.RecoveryStore, work.ID) error

func withLocalRestore(ctx context.Context, output io.Writer, run restoreLocalAction) int {
	installation, err := work.ParseID(os.Getenv("CODENAME_INSTALLATION_ID"))
	if err != nil || installation == (work.ID{}) {
		return reportCheckpointError(output, errAPIConfiguration)
	}
	store, err := openCheckpointDB(ctx, os.Getenv("CODENAME_RECOVERY_DATABASE_DSN_FILE"), postgres.Recovery)
	if err != nil {
		return reportCheckpointError(output, err)
	}
	defer store.Close()
	service, err := postgres.NewLocalRecoveryStore(store)
	if err == nil {
		err = run(ctx, store, service, installation)
	}
	if err != nil {
		return reportCheckpointError(output, err)
	}
	return 0
}

func writeRestoreStatus(output io.Writer, store *postgres.RecoveryStore, ctx context.Context, id work.ID) error {
	status, err := store.Status(ctx, id)
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(status)
}

func continueLocalRestore(ctx context.Context, store *postgres.Store, service *postgres.RecoveryStore, id work.ID,
	options restoreReplayOptions, output io.Writer) error {
	status, err := service.Status(ctx, id)
	if err != nil {
		return err
	}
	if status.Stage == recovery.AwaitingCheckpoint || status.Stage == recovery.CheckpointUnavailable {
		if err := replayLocalCheckpoints(ctx, store, service, id, options); err != nil {
			return err
		}
		return writeRestoreStatus(output, service, ctx, id)
	}
	if options.kit != "" {
		return recovery.ErrRestore
	}
	status, err = service.Continue(ctx, id)
	if status.Stage != "" {
		err = errors.Join(err, json.NewEncoder(output).Encode(status))
	}
	return err
}

type restoreReplayOptions struct {
	kit, destinations, backupFile string
	head                          recovery.Head
	fallback                      work.Digest
	expectedSet                   bool
}

func parseRestoreReplay(args []string) (restoreReplayOptions, error) {
	var options restoreReplayOptions
	if len(args) == 0 {
		return options, nil
	}
	var head, fallback string
	flags := flag.NewFlagSet("restore continue", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&options.kit, "recovery-kit", "", "root-owned recovery kit JSON")
	flags.StringVar(&head, "checkpoint-head", "", "independently preserved sequence:generation:digest")
	flags.StringVar(&options.destinations, "checkpoint-destinations", "", "local 0400 JSON list of authorized destination credentials")
	flags.StringVar(&options.backupFile, "backup-credential-file", "", "local backup credential for checking destination separation")
	flags.StringVar(&fallback, "checkpoint-fallback", "", "destination ID to use if the backed-up source is unavailable")
	if flags.Parse(args) != nil || flags.NArg() != 0 || options.kit == "" {
		return restoreReplayOptions{}, errUsage
	}
	if head != "" {
		var err error
		options.head, err = parseCheckpointHead(head)
		if err != nil {
			return restoreReplayOptions{}, err
		}
		options.expectedSet = true
	}
	if fallback != "" {
		if len(fallback) != hex.EncodedLen(len(options.fallback)) {
			return restoreReplayOptions{}, errUsage
		}
		if _, err := hex.Decode(options.fallback[:], []byte(fallback)); err != nil || fallback != options.fallback.String() ||
			options.fallback == (work.Digest{}) || options.destinations == "" {
			return restoreReplayOptions{}, errUsage
		}
	}
	return options, nil
}

func parseCheckpointHead(value string) (recovery.Head, error) {
	var head recovery.Head
	sequence, rest, _ := strings.Cut(value, ":")
	generation, digest, _ := strings.Cut(rest, ":")
	seq, seqErr := strconv.ParseUint(sequence, 10, 63)
	gen, genErr := strconv.ParseUint(generation, 10, 63)
	if len(digest) != hex.EncodedLen(len(head.Digest)) {
		return recovery.Head{}, errUsage
	}
	size, digestErr := hex.Decode(head.Digest[:], []byte(digest))
	if seqErr != nil || genErr != nil || digestErr != nil || size != len(head.Digest) ||
		seq == 0 || gen == 0 || head.Digest == (work.Digest{}) || digest != head.Digest.String() {
		return recovery.Head{}, errUsage
	}
	head.Sequence, head.Generation = seq, work.Generation(gen)
	return head, nil
}

func readCheckpointKitKey(path string) (ed25519.PublicKey, error) {
	raw, err := readSecretKeyFile(path, 0, protectedFileLimit)
	if err != nil {
		return nil, recovery.ErrCheckpoint
	}
	defer clear(raw)
	var kit restoreKit
	if json.Unmarshal(raw, &kit) != nil {
		return nil, recovery.ErrCheckpoint
	}
	public, err := hex.DecodeString(kit.CheckpointVerifyKey)
	if err != nil || len(public) != ed25519.PublicKeySize {
		return nil, recovery.ErrCheckpoint
	}
	return public, nil
}

type restoreStart struct {
	from, kit, storage, dsn, passfile, tool, scratch, keyDir string
	databaseLogins                                           string
	apiUID, workerUID                                        int
	drill, dbaPrepared                                       bool
}

func parseRestoreStart(args []string) (restoreStart, error) {
	var start restoreStart
	flags := flag.NewFlagSet("restore", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&start.from, "from", "", "signed backup artifact digest")
	flags.StringVar(&start.kit, "recovery-kit", "", "offline recovery kit")
	flags.StringVar(&start.storage, "storage-file", "", "root-owned read-only backup storage configuration")
	flags.StringVar(&start.dsn, "dsn-file", "", "passwordless DSN for the isolated restore database")
	flags.StringVar(&start.passfile, "passfile", "", "0600 libpq passfile")
	flags.StringVar(&start.tool, "postgres-tool", "", "absolute path to pg_restore")
	flags.StringVar(&start.scratch, "scratch", "", "private scratch directory")
	flags.StringVar(&start.keyDir, "keys-dir", "", "empty root-owned directory for restored key files")
	flags.IntVar(&start.apiUID, "key-api-uid", 0, "API UID")
	flags.IntVar(&start.workerUID, "worker-uid", 0, "worker UID")
	flags.StringVar(&start.databaseLogins, "db-logins-file", "", "root-owned database login rotation configuration")
	flags.BoolVar(&start.dbaPrepared, "dba-prepared", false, "verify privileges already prepared by the DBA")
	flags.BoolVar(&start.drill, "drill", false, "restore into the isolated database for rehearsal")
	if flags.Parse(args) != nil || flags.NArg() != 0 || start.from == "" || start.kit == "" || start.storage == "" ||
		start.dsn == "" || start.tool == "" || start.scratch == "" || start.databaseLogins == "" {
		return restoreStart{}, errUsage
	}
	return start, nil
}

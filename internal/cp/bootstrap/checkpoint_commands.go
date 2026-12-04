//go:build linux

package bootstrap

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/user"
	"strconv"

	"github.com/codename-dev/codename/internal/adapters/backup"
	"github.com/codename-dev/codename/internal/adapters/postgres"
	local "github.com/codename-dev/codename/internal/cp/local/recovery"
	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/egress"
)

const checkpointUsage = "usage: codename-server checkpoint destination set|verify [flags] | checkpoint export"

type checkpointCommand struct {
	verb, backupFile, endpoint, bucket, organization   string
	moveKey, kit, forcedConfirmation, backupRunOptions string
	force                                              bool
}

func runCheckpointCommand(ctx context.Context, args []string, input io.Reader, output io.Writer) int {
	if len(args) > 0 && args[0] == "key" {
		return runCheckpointKeys(ctx, args[1:], output)
	}
	command, err := parseCheckpointCommand(args)
	if err != nil || os.Geteuid() != 0 {
		_, _ = fmt.Fprintln(output, checkpointUsage)
		return 2
	}
	installation, err := work.ParseID(os.Getenv("CODENAME_INSTALLATION_ID"))
	if err != nil {
		return reportCheckpointError(output, errAPIConfiguration)
	}
	store, err := openCheckpointDB(ctx, os.Getenv("CODENAME_RECOVERY_DATABASE_DSN_FILE"), postgres.Recovery)
	if err != nil {
		return reportCheckpointError(output, err)
	}
	defer store.Close()
	if command.verb == "export" {
		if err := exportCheckpoints(ctx, store, installation, output); err != nil {
			return reportCheckpointError(output, err)
		}
		return 0
	}
	uid, err := checkpointWorkerUID()
	if err != nil {
		return reportCheckpointError(output, err)
	}
	run := checkpointLocal{
		Store: store, Installation: installation, Path: local.CheckpointPath, WorkerUID: uid, Egress: egress.New(),
	}
	err = store.WithCheckpointDestination(ctx, installation, func(ctx context.Context) error {
		if command.verb == "set" {
			return run.set(ctx, command, input)
		}
		return run.verify(ctx, command, output)
	})
	if err != nil {
		return reportCheckpointError(output, err)
	}
	return 0
}

func parseCheckpointCommand(args []string) (checkpointCommand, error) {
	if len(args) == 1 && args[0] == "export" {
		return checkpointCommand{verb: "export"}, nil
	}
	if len(args) < 2 || args[0] != "destination" || (args[1] != "set" && args[1] != "verify") {
		return checkpointCommand{}, errUsage
	}
	command := checkpointCommand{verb: args[1]}
	flags := flag.NewFlagSet("checkpoint destination", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&command.backupFile, "backup-credential-file", "", "path to the CP backup credential JSON")
	if command.verb == "set" {
		flags.StringVar(&command.endpoint, "endpoint", "", "checkpoint object storage origin")
		flags.StringVar(&command.bucket, "bucket", "", "checkpoint bucket")
		flags.StringVar(&command.organization, "organization", "", "installation owner organization")
		flags.StringVar(&command.moveKey, "recovery-key", "", "local Ed25519 recovery signing seed for a destination transfer")
		flags.StringVar(&command.kit, "recovery-kit", "", "local recovery kit while registering a restored destination")
		flags.BoolVar(&command.force, "force-unreachable-source", false, "move a destination whose former store cannot be reached")
		flags.StringVar(&command.forcedConfirmation, "confirm", "", "explicit forced-transfer confirmation")
		flags.StringVar(&command.backupRunOptions, "backup-run-options-file", "", "local 0400 JSON argv for an immediate approved backup")
	}
	if err := flags.Parse(args[2:]); err != nil || flags.NArg() != 0 || command.backupFile == "" {
		return checkpointCommand{}, errUsage
	}
	return command, nil
}

func checkpointWorkerUID() (int, error) {
	account, err := user.Lookup("codename-worker")
	if err != nil {
		return 0, local.ErrCheckpointCredential
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil || uid <= 0 {
		return 0, local.ErrCheckpointCredential
	}
	return uid, nil
}

func reportCheckpointError(output io.Writer, err error) int {
	if code := errcode.Of(err); errors.Is(err, code) {
		_, _ = fmt.Fprintln(output, code)
		if advice := postgres.RestorePreflightAdvice(err); advice != "" {
			_, _ = fmt.Fprintln(output, advice)
		}
		entry, _ := errcode.Lookup(code)
		return entry.CLIExit
	}
	_, _ = fmt.Fprintln(output, err)
	return 1
}

type checkpointLocalStore interface {
	ReadCheckpointLocation(context.Context, work.ID) (recovery.CheckpointLocation, error)
	ReadCheckpointHead(context.Context, work.ID) (recovery.Head, error)
	ReadCheckpointBatch(context.Context, work.ID, uint64) (recovery.CheckpointBatch, error)
	SaveCheckpointLocation(context.Context, work.ID, recovery.CheckpointLocation, uint64, string) error
}

type checkpointLocal struct {
	Store        checkpointLocalStore
	Installation work.ID
	Path         string
	WorkerUID    int
	Egress       ports.Egress
}

func (r checkpointLocal) set(ctx context.Context, command checkpointCommand, input io.Reader) error {
	unlock, err := local.LockCheckpointCredential(r.Path)
	if err != nil {
		return err
	}
	defer unlock()
	credential, err := r.readCandidate(command, input)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(credential)
	if err != nil {
		return local.ErrCheckpointCredential
	}
	defer clear(raw)
	previous, err := r.Store.ReadCheckpointLocation(ctx, r.Installation)
	if err != nil || previous.CredentialGeneration >= math.MaxInt64 {
		return errors.Join(local.ErrCheckpointCredential, err)
	}
	prior, err := readCheckpointGeneration(r.Path, r.WorkerUID, previous.CredentialGeneration)
	clear(prior)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := local.PrepareCheckpointDirectory(r.Path); err != nil {
		return err
	}
	return r.setDestination(ctx, command, previous, credential, raw)
}

func (r checkpointLocal) verifyCandidate(ctx context.Context, credential checkpointCredentialFile, previous recovery.CheckpointLocation, backupFile string) error {
	remote, release, err := openCheckpointRemote(r.Egress, credential)
	if err != nil {
		return err
	}
	defer release()
	if err := r.ensureCheckpointSeparate(remote, backupFile); err != nil {
		return err
	}
	if err := remote.VerifyCheckpointWrites(ctx); err != nil {
		return err
	}
	current, currentErr := checkpointDestinationID(previous.Endpoint, previous.Bucket)
	candidate, candidateErr := checkpointDestinationID(credential.Endpoint, credential.Bucket)
	if currentErr == nil && candidateErr == nil && current == candidate {
		return nil
	}
	_, err = r.copyCheckpointChain(ctx, remote)
	return err
}

func (r checkpointLocal) copyCheckpointChain(ctx context.Context, remote *backup.S3) (recovery.Head, error) {
	var verifier recovery.CheckpointVerifier
	var base recovery.Head
	for {
		batch, err := r.Store.ReadCheckpointBatch(ctx, r.Installation, base.Sequence)
		if err != nil {
			return base, err
		}
		if len(batch.Entries) == 0 {
			return base, r.verifyCheckpointEnd(ctx, remote, base, io.Discard)
		}
		head := batch.Entries[len(batch.Entries)-1].Head
		if !verifier.Initialized() {
			verifier, err = recovery.NewCheckpointVerifier(r.Installation, base, batch.Key)
			if err != nil {
				return base, err
			}
		}
		base, err = verifier.Replicate(ctx, remote, head, batch.Entries)
		if err != nil {
			return base, err
		}
	}
}

func checkpointFingerprint(c checkpointCredentials) string {
	digest := sha256.New()
	for _, value := range []string{c.AccessKeyID, c.SecretKey, c.SessionToken} {
		_, _ = io.WriteString(digest, value)
		_, _ = digest.Write([]byte{0})
	}
	return hex.EncodeToString(digest.Sum(nil)[:8])
}

func (r checkpointLocal) readCandidate(command checkpointCommand, input io.Reader) (checkpointCredentialFile, error) {
	org, err := work.ParseID(command.organization)
	if err != nil {
		return checkpointCredentialFile{}, local.ErrCheckpointCredential
	}
	credential := checkpointCredentialFile{
		Installation: r.Installation, Organization: org, Endpoint: command.endpoint, Bucket: command.bucket,
	}
	raw, err := io.ReadAll(io.LimitReader(input, local.MaxCheckpointCredential+1))
	defer clear(raw)
	if err != nil || len(raw) > local.MaxCheckpointCredential || json.Unmarshal(raw, &credential.checkpointCredentials) != nil {
		return checkpointCredentialFile{}, local.ErrCheckpointCredential
	}
	return credential, nil
}

func (r checkpointLocal) ensureCheckpointSeparate(checkpoint *backup.S3, backupFile string) error {
	raw, err := readAPISecret(backupFile, local.MaxCheckpointCredential)
	if err != nil {
		return local.ErrCheckpointCredential
	}
	defer clear(raw)
	var credential checkpointCredentialFile
	if json.Unmarshal(raw, &credential) != nil {
		return local.ErrCheckpointCredential
	}
	credential.Installation = r.Installation
	backupStore, release, err := openCheckpointRemote(r.Egress, credential)
	if err != nil {
		return err
	}
	defer release()
	if !checkpoint.SeparateFrom(backupStore) {
		return errcode.RECOVERY002
	}
	return nil
}

func (r checkpointLocal) verify(ctx context.Context, command checkpointCommand, output io.Writer) error {
	unlock, err := local.LockCheckpointCredential(r.Path)
	if err != nil {
		return err
	}
	defer unlock()
	location, err := r.Store.ReadCheckpointLocation(ctx, r.Installation)
	if err != nil || location.VerifiedAt.IsZero() {
		return errors.Join(local.ErrCheckpointCredential, err)
	}
	remote, release, err := checkpointRemoteFromFile(r.Path, r.WorkerUID, r.Installation, r.Egress, location)
	if err != nil {
		return err
	}
	defer release()
	if err := r.ensureCheckpointSeparate(remote, command.backupFile); err != nil {
		return err
	}
	allowed, err := remote.VerifyCheckpointAccess(ctx)
	if err != nil {
		return err
	}
	if allowed {
		_, _ = fmt.Fprintln(output, "warning: checkpoint credentials can delete objects")
	}
	if err := r.verifyEnd(ctx, remote, output); err != nil {
		return err
	}
	raw, err := local.ReadCheckpointCredential(local.CheckpointCredentialPath(r.Path, location.CredentialGeneration), r.WorkerUID)
	clear(raw)
	if location.CredentialGeneration == 1 && errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return local.PruneCheckpointCredentials(r.Path, location.CredentialGeneration)
}

func (r checkpointLocal) verifyEnd(ctx context.Context, remote *backup.S3, output io.Writer) error {
	head, err := r.Store.ReadCheckpointHead(ctx, r.Installation)
	if err != nil {
		return err
	}
	return r.verifyCheckpointEnd(ctx, remote, head, output)
}

func (r checkpointLocal) verifyCheckpointEnd(ctx context.Context, remote *backup.S3, head recovery.Head, output io.Writer) error {
	end, err := remote.CheckpointEnd(ctx)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(output, "checkpoint database=%d remote=%d\n", head.Sequence, end)
	if head.Sequence != end {
		return recovery.ErrCheckpoint
	}
	if end == 0 {
		return nil
	}
	raw, err := remote.GetCheckpoint(ctx, end)
	if err != nil {
		return err
	}
	batch, err := r.Store.ReadCheckpointBatch(ctx, r.Installation, end-1)
	if err != nil || len(batch.Entries) == 0 || batch.Entries[0].Head != head {
		return errors.Join(recovery.ErrCheckpoint, err)
	}
	expected, err := json.Marshal(batch.Entries[0])
	if err != nil || !bytes.Equal(raw, expected) {
		return recovery.ErrCheckpoint
	}
	return nil
}

type checkpointExportSource interface {
	ReadCheckpointBatch(context.Context, work.ID, uint64) (recovery.CheckpointBatch, error)
}

func exportCheckpoints(ctx context.Context, store checkpointExportSource, installation work.ID, output io.Writer) error {
	encoder := json.NewEncoder(output)
	var verifier recovery.CheckpointVerifier
	var base recovery.Head
	for {
		batch, err := store.ReadCheckpointBatch(ctx, installation, base.Sequence)
		if err != nil || len(batch.Entries) == 0 {
			return err
		}
		head := batch.Entries[len(batch.Entries)-1].Head
		if !verifier.Initialized() {
			verifier, err = recovery.NewCheckpointVerifier(installation, base, batch.Key)
			if err != nil {
				return err
			}
		}
		for _, entry := range batch.Entries {
			if err := verifier.Accept(entry); err != nil {
				return err
			}
			if err := encoder.Encode(entry); err != nil {
				return err
			}
		}
		base = head
	}
}

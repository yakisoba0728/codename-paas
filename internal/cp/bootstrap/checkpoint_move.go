//go:build linux

package bootstrap

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/adapters/backup"
	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/signing"
	local "github.com/codename-dev/codename/internal/cp/local/recovery"
	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

const forcedTransferConfirmation = "MOVE WITHOUT SOURCE"

func checkpointDestinationID(endpoint, bucket string) (work.Digest, error) {
	canonical, _, err := ports.BackupStorageScope(endpoint, bucket, "")
	if err != nil {
		return work.Digest{}, recovery.ErrCheckpoint
	}
	return recovery.DestinationID(canonical, bucket), nil
}

func (r checkpointLocal) setDestination(ctx context.Context, command checkpointCommand,
	previous recovery.CheckpointLocation, credential checkpointCredentialFile, raw []byte,
) error {
	candidate, err := checkpointDestinationID(credential.Endpoint, credential.Bucket)
	if err != nil {
		return err
	}
	location := recovery.CheckpointLocation{
		Organization: credential.Organization, Endpoint: credential.Endpoint, Bucket: credential.Bucket,
		CredentialGeneration: previous.CredentialGeneration + 1,
	}
	if err := local.RemoveUncommittedCheckpointCredentials(r.Path, previous.CredentialGeneration); err != nil {
		return err
	}
	prior, _ := checkpointDestinationID(previous.Endpoint, previous.Bucket)
	moving := previous.CredentialGeneration != 0 && prior != candidate
	store, persistent := r.Store.(*postgres.Store)
	if persistent {
		restoring, err := store.CheckpointRestorePending(ctx, r.Installation)
		if err != nil {
			return err
		}
		if restoring {
			if command.force {
				return recovery.ErrCheckpoint
			}
			return r.registerRestoredCredential(ctx, location, previous.CredentialGeneration, credential, raw, command, candidate, moving)
		}
	}
	if !moving {
		if command.force || command.forcedConfirmation != "" || command.backupRunOptions != "" {
			return recovery.ErrCheckpoint
		}
		if err := r.verifyCandidate(ctx, credential, previous, command.backupFile); err != nil {
			return err
		}
		return r.installCheckpointCredential(ctx, location, previous.CredentialGeneration, credential, raw)
	}
	if !persistent || prior == (work.Digest{}) {
		return recovery.ErrCheckpoint
	}
	return r.moveCheckpointDestination(ctx, store, command, previous, location, credential, raw, prior, candidate)
}

func (r checkpointLocal) installCheckpointCredential(ctx context.Context, location recovery.CheckpointLocation,
	previous uint64, credential checkpointCredentialFile, raw []byte,
) error {
	if err := r.createCheckpointCredential(location, raw); err != nil {
		return err
	}
	location.VerifiedAt = time.Now().UTC()
	return r.Store.SaveCheckpointLocation(ctx, r.Installation, location, previous, checkpointFingerprint(credential.checkpointCredentials))
}

func (r checkpointLocal) createCheckpointCredential(location recovery.CheckpointLocation, raw []byte) error {
	path := local.CheckpointCredentialPath(r.Path, location.CredentialGeneration)
	return local.CreateCheckpointCredential(path, r.WorkerUID, raw)
}

func (r checkpointLocal) registerRestoredCredential(ctx context.Context, location recovery.CheckpointLocation,
	previous uint64, credential checkpointCredentialFile, raw []byte, command checkpointCommand, destination work.Digest, moved bool,
) error {
	remote, release, err := openCheckpointRemote(r.Egress, credential)
	if err != nil {
		return err
	}
	defer release()
	if err := r.ensureCheckpointSeparate(remote, command.backupFile); err != nil {
		return err
	}
	if err := remote.VerifyCheckpointWrites(ctx); err != nil {
		return err
	}
	base, err := r.Store.ReadCheckpointHead(ctx, r.Installation)
	if err != nil {
		return err
	}
	key, err := readCheckpointKitKey(command.kit)
	if err != nil {
		return err
	}
	if err := recovery.CheckRestoredDestination(ctx, recovery.HandoverReplica(remote), destination, r.Installation, base, key, moved); err != nil {
		return err
	}
	return r.installCheckpointCredential(ctx, location, previous, credential, raw)
}

type checkpointTransfer struct {
	old, next             *backup.S3
	sourceID, targetID    work.Digest
	previous              uint64
	destination           recovery.CheckpointLocation
	key                   *signing.Ed25519
	emergency             func(context.Context) (ports.BackupArchiveResult, error)
	credentialFingerprint string
}

func (r checkpointLocal) moveCheckpointDestination(ctx context.Context, store *postgres.Store, command checkpointCommand,
	previous, destination recovery.CheckpointLocation, credential checkpointCredentialFile, raw []byte, from, to work.Digest,
) error {
	moving, release, err := r.openCheckpointTransfer(ctx, command, previous, destination, credential, from, to)
	if err != nil {
		return err
	}
	defer release()
	if _, err := r.copyCheckpointChain(ctx, moving.next); err != nil {
		return err
	}
	if err := r.createCheckpointCredential(destination, raw); err != nil {
		return err
	}
	var committed bool
	acquired, err := store.WithCheckpointReplication(ctx, r.Installation, func(ctx context.Context) error {
		var err error
		committed, err = r.publishCheckpointTransfer(ctx, store, moving)
		return err
	})
	if !acquired {
		return errors.Join(err, recovery.ErrCheckpoint)
	}
	if committed && moving.emergency != nil {
		backupCtx, cancel := context.WithTimeout(ctx, 30*time.Minute)
		defer cancel()
		result, backupErr := moving.emergency(backupCtx)
		auditErr := store.AuditCheckpointTransferBackup(ctx, r.Installation, result.Artifact, result.Manifest)
		return errors.Join(err, backupErr, auditErr)
	}
	return err
}

func (r checkpointLocal) openCheckpointTransfer(ctx context.Context, command checkpointCommand, previous, destination recovery.CheckpointLocation,
	credential checkpointCredentialFile, from, to work.Digest,
) (checkpointTransfer, func(), error) {
	seed, err := readSecretKeyFile(command.moveKey, 0, protectedFileLimit)
	if err != nil {
		return checkpointTransfer{}, nil, recovery.ErrCheckpoint
	}
	defer clear(seed)
	key, err := signing.NewEd25519(seed)
	if err != nil {
		return checkpointTransfer{}, nil, recovery.ErrCheckpoint
	}
	next, closeNext, err := openCheckpointRemote(r.Egress, credential)
	if err != nil {
		return checkpointTransfer{}, nil, err
	}
	old, closeOld, err := r.transferSource(ctx, previous, command.force)
	if err != nil {
		closeNext()
		return checkpointTransfer{}, nil, err
	}
	close := func() { closeOld(); closeNext() }
	if err := r.ensureCheckpointSeparate(next, command.backupFile); err != nil {
		close()
		return checkpointTransfer{}, nil, err
	}
	if err := next.VerifyCheckpointWrites(ctx); err != nil {
		close()
		return checkpointTransfer{}, nil, err
	}
	emergency, closeBackup, err := r.configureForcedTransfer(command, old)
	if err != nil {
		close()
		return checkpointTransfer{}, nil, err
	}
	return checkpointTransfer{old: old, next: next, sourceID: from, targetID: to, previous: previous.CredentialGeneration,
			destination: destination, key: key, emergency: emergency, credentialFingerprint: checkpointFingerprint(credential.checkpointCredentials)},
		func() { closeBackup(); close() }, nil
}

func (r checkpointLocal) transferSource(ctx context.Context, previous recovery.CheckpointLocation, probeWrite bool) (*backup.S3, func(), error) {
	remote, closeRemote, err := checkpointRemoteFromFile(r.Path, r.WorkerUID, r.Installation, r.Egress, previous)
	if errors.Is(err, local.ErrCheckpointCredential) {
		return nil, func() {}, nil
	}
	if err != nil {
		return nil, nil, err
	}
	_, err = remote.CheckpointEnd(ctx)
	if err == nil && probeWrite {
		err = remote.VerifyCheckpointWrites(ctx)
	}
	if err != nil {
		closeRemote()
		return nil, func() {}, nil
	}
	return remote, closeRemote, nil
}

func (r checkpointLocal) configureForcedTransfer(command checkpointCommand, source *backup.S3) (
	func(context.Context) (ports.BackupArchiveResult, error), func(), error,
) {
	if source != nil && !command.force && command.forcedConfirmation == "" && command.backupRunOptions == "" {
		return nil, func() {}, nil
	}
	if source != nil || !command.force || command.forcedConfirmation != forcedTransferConfirmation {
		return nil, nil, recovery.ErrCheckpoint
	}
	options, err := forcedArchiveOptions(command)
	if err != nil {
		return nil, nil, err
	}
	return r.prepareForcedCheckpointBackup(options)
}

func forcedArchiveOptions(command checkpointCommand) (archiveCommand, error) {
	raw, err := readSecretKeyFile(command.backupRunOptions, 0, protectedFileLimit)
	if err != nil {
		return archiveCommand{}, err
	}
	defer clear(raw)
	var args []string
	if json.Unmarshal(raw, &args) != nil {
		return archiveCommand{}, errUsage
	}
	options, err := parseArchiveArguments(append([]string{"run"}, args...), false)
	if err != nil || options.credential != command.backupFile {
		return archiveCommand{}, errUsage
	}
	dump, err := readAPISecret(options.dsn, 4096)
	if err != nil {
		return archiveCommand{}, err
	}
	defer clear(dump)
	recovery, err := readAPISecret(os.Getenv("CODENAME_RECOVERY_DATABASE_DSN_FILE"), 4096)
	if err != nil {
		return archiveCommand{}, err
	}
	defer clear(recovery)
	if !postgres.SameRestoreDatabase(strings.TrimSpace(string(dump)), strings.TrimSpace(string(recovery))) {
		return archiveCommand{}, errUsage
	}
	return options, nil
}

func (r checkpointLocal) prepareForcedCheckpointBackup(command archiveCommand) (
	func(context.Context) (ports.BackupArchiveResult, error), func(), error,
) {
	raw, err := readAPISecret(command.credential, 8192)
	if err != nil {
		return nil, nil, err
	}
	defer clear(raw)
	var credential backupArchiveCredential
	if json.Unmarshal(raw, &credential) != nil || credential.Installation != r.Installation || credential.Organization == (work.ID{}) {
		return nil, nil, recovery.ErrCheckpoint
	}
	remote, closeRemote, err := openBackupStorage(r.Egress, credential.Endpoint, credential.Bucket, credential.Prefix, credential.backupStorageCredential)
	if err != nil {
		return nil, nil, err
	}
	execute, closeExecutor, err := command.executor(remote)
	if err != nil {
		closeRemote()
		return nil, nil, err
	}
	run := func(ctx context.Context) (ports.BackupArchiveResult, error) {
		return execute(ctx, ports.BackupArchiveRequest{Installation: credential.Installation, Organization: credential.Organization,
			Destination: credential.Destination, Credential: credential.Credential})
	}
	return run, func() { closeExecutor(); closeRemote() }, nil
}

func (r checkpointLocal) publishCheckpointTransfer(ctx context.Context, store *postgres.Store, move checkpointTransfer) (bool, error) {
	public := move.key.PublicKey()
	for {
		copied, err := r.copyCheckpointChain(ctx, move.next)
		if err != nil {
			return false, err
		}
		oldHead := copied
		if move.old != nil {
			oldHead, err = r.copyCheckpointChain(ctx, move.old)
			if err != nil {
				return false, err
			}
		}
		base, generation, err := store.CheckpointMoveBase(ctx, r.Installation, public[:])
		if err != nil {
			return false, err
		}
		if copied != base || oldHead != base {
			continue
		}
		entry, err := r.recordCheckpointTransfer(ctx, store, move, base, generation, public[:])
		if errors.Is(err, postgres.ErrCheckpointMovedHead) {
			continue
		}
		if err != nil {
			return false, err
		}
		body, err := json.Marshal(entry)
		if err != nil {
			return true, err
		}
		return true, move.next.PutCheckpoint(ctx, entry.Sequence, body)
	}
}

func (r checkpointLocal) recordCheckpointTransfer(ctx context.Context, store *postgres.Store, move checkpointTransfer, base recovery.Head,
	generation work.Generation, public ed25519.PublicKey,
) (recovery.Checkpoint, error) {
	subject, err := (recovery.SubjectKey{Kind: recovery.SubjectDestination, ID: r.Installation, Destination: move.targetID}).Ref()
	if err != nil {
		return recovery.Checkpoint{}, err
	}
	entry, err := recovery.SignCheckpoint(base, r.Installation, generation, recovery.DestinationMoved, subject, time.Now(), move.key.Sign)
	if err != nil {
		return recovery.Checkpoint{}, err
	}
	if move.old != nil {
		attempt, err := (id.Random{}).New()
		if err != nil {
			return recovery.Checkpoint{}, err
		}
		handover, err := recovery.SignHandover(recovery.Handover{
			Installation: r.Installation, Attempt: attempt, Source: move.sourceID, Destination: move.targetID,
			CredentialGeneration: move.destination.CredentialGeneration, Sequence: base.Sequence, HeadDigest: base.Digest,
		}, move.key.Sign)
		if err != nil {
			return recovery.Checkpoint{}, err
		}
		body, err := json.Marshal(handover)
		if err != nil {
			return recovery.Checkpoint{}, err
		}
		if err := move.old.Put(ctx, "handover/"+handover.Name(), body); err != nil {
			return recovery.Checkpoint{}, err
		}
	}
	destination := move.destination
	destination.VerifiedAt = time.Now().UTC()
	return entry, store.CommitCheckpointMove(ctx, r.Installation, destination, move.previous, base, entry, public, move.credentialFingerprint, move.emergency != nil)
}

//go:build linux

package bootstrap

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"encoding/hex"
	jsonv2 "encoding/json/v2"
	"errors"
	"flag"
	"io"
	"math"
	"os"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/adapters/backup"
	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
	"github.com/codename-dev/codename/internal/transport/egress"
)

type archiveCreation struct {
	archive        *backup.Archive
	dump           backup.DumpSource
	recipient      string
	private        ed25519.PrivateKey
	keys           backup.KeyFileSource
	checkpointKeys bool
}

func (r archiveCreation) execute(ctx context.Context, input ports.BackupArchiveRequest) (ports.BackupArchiveResult, error) {
	if input.Artifact != (work.Digest{}) || r.dump == nil || len(r.private) != ed25519.PrivateKeySize {
		return ports.BackupArchiveResult{}, cpipc.ErrDenied
	}
	manifest, err := r.create(ctx, input)
	if err != nil {
		return ports.BackupArchiveResult{}, errcode.BACKUP001
	}
	return ports.BackupArchiveResult{Artifact: manifest.Digest, Manifest: manifest.EncryptedDigest}, nil
}

func (r archiveCreation) create(ctx context.Context, input ports.BackupArchiveRequest) (backup.Manifest, error) {
	sign := func(message []byte) ([]byte, error) { return ed25519.Sign(r.private, message), nil }
	if r.keys == nil {
		return r.archive.CreateForOrganization(ctx, r.dump, input.Installation, input.Organization, time.Now(), r.recipient, sign)
	}
	create := func(keys backup.KeyFileSource) (backup.Manifest, error) {
		return r.archive.CreateForOrganizationWithKeyFiles(ctx, r.dump, input.Installation, input.Organization, time.Now(), r.recipient, sign, keys)
	}
	if !r.checkpointKeys {
		return create(r.keys)
	}
	if _, err := os.Lstat(checkpointKeysPath); errors.Is(err, os.ErrNotExist) {
		// The snapshot still rejects a delegated key if local wrapping material is missing.
		return create(r.keys)
	}
	var manifest backup.Manifest
	err := withCheckpointKeyFiles(func(files checkpointKeyFiles) error {
		var err error
		manifest, err = create(func(ctx context.Context) (backup.KeyFiles, error) {
			keyFiles, err := r.keys(ctx)
			delegated := backup.CheckpointSigningSnapshot(ctx)
			if err != nil || delegated == nil {
				return keyFiles, err
			}
			keyFiles.CheckpointSigning, err = files.backup(delegated, r.recipient)
			return keyFiles, err
		})
		return err
	})
	return manifest, err
}

// The local one-shot verifier receives the offline identity for one rehearsal.

type archiveVerification struct {
	archive    *backup.Archive
	restore    backup.RestoreTarget
	rehearse   func(context.Context, func(context.Context) error, func(context.Context) error) error
	checkpoint func(context.Context, work.ID, ports.BackupDatabaseEvidence) (postgres.CheckpointKeyRef, error)
	public     ed25519.PublicKey
	recovery   secretvalue.Value
	keys       backup.KeyFileTarget
}

func (r archiveVerification) execute(ctx context.Context, input ports.BackupArchiveRequest) (ports.BackupArchiveResult, error) {
	if input.Artifact == (work.Digest{}) || r.restore == nil || r.rehearse == nil || r.checkpoint == nil || len(r.public) != ed25519.PublicKeySize {
		return ports.BackupArchiveResult{}, cpipc.ErrDenied
	}
	manifest, err := r.archive.LoadManifest(ctx, input.Artifact, input.Installation, r.public, r.recovery)
	if err != nil {
		return ports.BackupArchiveResult{}, verificationFailure(err)
	}
	if !validBackupScope(manifest, input.Organization) || manifest.EncryptedDigest != input.Manifest {
		return ports.BackupArchiveResult{}, errcode.BACKUP001
	}
	var staged backup.KeyFiles
	defer func() {
		clear(staged.Wrapped)
		clear(staged.Recipients)
	}()
	err = r.rehearse(ctx, func(ctx context.Context) error {
		return applyBackupArchive(ctx, r.archive, manifest, input.Installation, r.public, r.recovery, r.restore, &staged)
	}, func(ctx context.Context) error {
		key, err := r.checkpoint(ctx, input.Installation, *manifest.Database)
		if err != nil {
			return err
		}
		if err := verifyArchivedCheckpointWrap(key, r.recovery, staged.CheckpointSigning); err != nil {
			return err
		}
		if manifest.KeyFiles == nil {
			return nil
		}
		if r.keys == nil {
			return errcode.REQ006
		}
		return r.keys(ctx, staged)
	})
	if err != nil {
		return ports.BackupArchiveResult{}, verificationFailure(err)
	}
	return ports.BackupArchiveResult{Artifact: manifest.Digest, Manifest: manifest.EncryptedDigest}, nil
}

func validBackupScope(manifest backup.Manifest, organization work.ID) bool {
	return manifest.Database != nil && manifest.Organization != nil && *manifest.Organization == organization
}

func applyBackupArchive(ctx context.Context, archive *backup.Archive, manifest backup.Manifest, installation work.ID,
	public ed25519.PublicKey, recoveryKey secretvalue.Value, target backup.RestoreTarget, staged *backup.KeyFiles,
) error {
	var err error
	if manifest.KeyFiles == nil {
		err = archive.Restore(ctx, manifest, installation, public, recoveryKey, target)
	} else {
		err = archive.RestoreWithKeyFiles(ctx, manifest, installation, public, recoveryKey, target,
			func(_ context.Context, keys backup.KeyFiles) error {
				*staged = keys
				return nil
			})
	}
	if err != nil {
		return verificationFailure(err)
	}
	return nil
}

func verificationFailure(err error) error {
	if errors.Is(err, backup.ErrObjectRead) {
		return errcode.New(errcode.WORK002, err)
	}
	if code := errcode.Of(err); code != errcode.PLATFORM002 && errors.Is(err, code) {
		return err
	}
	if errors.Is(err, backup.ErrPostgresConfiguration) {
		return backupLocalInputFailure(err)
	}
	if errors.Is(err, backup.ErrManifest) || errors.Is(err, backup.ErrIntegrity) ||
		errors.Is(err, recovery.ErrCheckpoint) {
		return errcode.New(errcode.BACKUP001, err)
	}
	var localFile *os.PathError
	if errors.As(err, &localFile) {
		return errcode.New(errcode.PLATFORM001, err)
	}
	return errcode.New(errcode.WORK002, err)
}

func backupLocalInputFailure(err error) error {
	if errors.Is(err, execargv.ErrPolicyIO) {
		return errcode.New(errcode.PLATFORM001, err)
	}
	var path *os.PathError
	if errors.As(err, &path) {
		return localKeyRestoreFailure(err)
	}
	return errcode.New(errcode.REQ006, err)
}

type archiveCommand struct {
	mode, socket, credential, dir, dsn, passfile, program, key, recipient, reader string
	uid                                                                           uint32
	maxBytes                                                                      int64
	keyAPI                                                                        int
	keyTarget, masterKit, checkpointKey, checkpointDSN                            string
}

func parseArchiveCommand(args []string) (archiveCommand, error) {
	return parseArchiveArguments(args, true)
}

func parseArchiveArguments(args []string, useSocket bool) (archiveCommand, error) {
	var c archiveCommand
	if len(args) < 1 || (args[0] != "run" && args[0] != "verify") {
		return c, errUsage
	}
	c.mode = args[0]
	flags := flag.NewFlagSet("backup "+c.mode, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&c.socket, "socket", "", "root executor socket")
	var uid uint
	flags.UintVar(&uid, "worker-uid", 0, "approved River worker UID")
	flags.StringVar(&c.credential, "backup-credential-file", "", "local backup credential compared by checkpoint verification")
	flags.StringVar(&c.dir, "scratch", "", "private scratch directory")
	flags.StringVar(&c.dsn, "dsn-file", "", "passwordless PostgreSQL DSN file for the dump or isolated rehearsal target")
	flags.StringVar(&c.passfile, "passfile", "", "0600 libpq passfile")
	flags.StringVar(&c.program, "postgres-tool", "", "absolute path to pg_dump or pg_restore")
	flags.IntVar(&c.keyAPI, "key-api-uid", 0, "API UID owning the storage recipients file")
	if c.mode == "verify" {
		flags.StringVar(&c.keyTarget, "key-restore-dir", "", "empty directory for the rehearsed storage key files")
		flags.StringVar(&c.masterKit, "master-key-file", "", "separately stored master key from the recovery kit")
		flags.StringVar(&c.reader, "read-credential-file", "", "independent scoped read-only S3 credentials")
		flags.StringVar(&c.key, "recovery-key-file", "", "offline age recovery identity for this rehearsal")
		flags.StringVar(&c.recipient, "verification-key-file", "", "Ed25519 public key in hexadecimal")
		flags.StringVar(&c.checkpointKey, "checkpoint-verification-key-file", "", "offline recovery checkpoint public key in hexadecimal")
		flags.StringVar(&c.checkpointDSN, "checkpoint-dsn-file", "", "passwordless backup reader DSN file for the same isolated database")
	} else {
		flags.StringVar(&c.key, "signing-key-file", "", "Ed25519 signing key in hexadecimal")
		flags.StringVar(&c.recipient, "recipient", "", "backup age recipient for backup run")
	}
	flags.Int64Var(&c.maxBytes, "max-bytes", 32<<30, "maximum encrypted archive size")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || (useSocket && c.socket == "") || uid == 0 ||
		uid > math.MaxUint32 || c.credential == "" || c.dir == "" || c.dsn == "" ||
		c.program == "" || c.key == "" || c.recipient == "" || c.maxBytes < 1 || c.mode == "verify" && c.reader == "" {
		return archiveCommand{}, errUsage
	}
	c.uid = uint32(uid)
	return c, nil
}

func runArchiveCommand(ctx context.Context, args []string, output io.Writer) int {
	if os.Geteuid() != 0 {
		return reportCheckpointError(output, errcode.REQ006)
	}
	command, err := parseArchiveCommand(args)
	if err != nil {
		_, _ = io.WriteString(output, "usage: codename-server backup run|verify [local executor options]\n")
		return reportCheckpointError(output, errcode.CLI001)
	}
	if err := command.serve(ctx); err != nil {
		return reportCheckpointError(output, verificationFailure(err))
	}
	return 0
}

func (c archiveCommand) serve(ctx context.Context) error {
	raw, err := readPrivateAPISecret(c.credential, 8192)
	if err != nil {
		return localKeyRestoreFailure(err)
	}
	defer clear(raw)
	var credential backupArchiveCredential
	if jsonv2.Unmarshal(raw, &credential, jsonv2.RejectUnknownMembers(true)) != nil {
		return errcode.REQ006
	}
	storage, err := c.storageCredential(credential.backupStorageCredential)
	if err != nil {
		return err
	}
	store, release, err := openBackupStorage(egress.New(), credential.Endpoint, credential.Bucket, credential.Prefix, storage)
	if err != nil {
		return errcode.New(errcode.REQ006, err)
	}
	defer release()
	execute, closeKeys, err := c.executor(store)
	if err != nil {
		return err
	}
	defer closeKeys()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	return cpipc.ServeBackupArchive(ctx, cpipc.BackupArchiveSocket(c.socket, c.mode == "verify"), c.uid, func(ctx context.Context, input ports.BackupArchiveRequest) (ports.BackupArchiveResult, error) {
		proof, err := credential.proof(input)
		if err != nil {
			return ports.BackupArchiveResult{}, cpipc.ErrDenied
		}
		if input.Installation != credential.Installation || input.Organization != credential.Organization ||
			input.Destination != credential.Destination || input.Credential != credential.Credential ||
			!hmac.Equal(proof[:], input.CredentialProof[:]) {
			return ports.BackupArchiveResult{}, cpipc.ErrDenied
		}
		return execute(ctx, input)
	})
}

func (c archiveCommand) storageCredential(writer backupStorageCredential) (backupStorageCredential, error) {
	if c.mode == "run" {
		return writer, nil
	}
	raw, err := readPrivateAPISecret(c.reader, 8192)
	if err != nil {
		return backupStorageCredential{}, localKeyRestoreFailure(err)
	}
	defer clear(raw)
	reader, err := parseBackupStorageCredential(raw)
	if err != nil || reader.AccessKeyID == writer.AccessKeyID || reader.SecretKey == writer.SecretKey {
		return backupStorageCredential{}, errcode.REQ006
	}
	return reader, nil
}

func (c archiveCommand) executor(objects backup.Objects) (ports.BackupArchiveExecutor, func(), error) {
	archive, err := backup.NewArchive(objects, c.dir, c.maxBytes)
	if err != nil {
		return nil, nil, backupLocalInputFailure(err)
	}
	raw, err := readPrivateAPISecret(c.dsn, 4096)
	if err != nil {
		return nil, nil, localKeyRestoreFailure(err)
	}
	dsn := strings.TrimSpace(string(raw))
	clear(raw)
	tool, err := backup.NewPostgres(c.program, c.program, c.dir, dsn, c.passfile, cpipc.BackupArchiveBudget)
	if err != nil {
		return nil, nil, backupLocalInputFailure(err)
	}
	if c.mode == "run" {
		return c.createExecutor(archive, tool.WithSnapshotEvidence(postgres.CaptureBackupEvidence))
	}
	return c.verifyExecutor(archive, tool, dsn)
}

func (c archiveCommand) createExecutor(archive *backup.Archive, tool *backup.Postgres) (ports.BackupArchiveExecutor, func(), error) {
	key, err := backupKeyBytes(c.key, ed25519.PrivateKeySize)
	if err != nil {
		return nil, nil, err
	}
	runner := archiveCreation{archive: archive, dump: tool, recipient: c.recipient, private: key, checkpointKeys: true}
	if c.keyAPI > 0 {
		runner.keys = configuredSecretKeyFiles(keyFileDirectory, c.keyAPI, int(c.uid)).backupKeys
	} else if os.Getenv(wrappedKeysFile) != "" || os.Getenv(recipientsFile) != "" {
		clear(key)
		return nil, nil, errcode.REQ006
	}
	return runner.execute, func() { clear(key) }, nil
}

func (c archiveCommand) verifyExecutor(archive *backup.Archive, tool *backup.Postgres, dsn string) (ports.BackupArchiveExecutor, func(), error) {
	key, err := backupKeyBytes(c.recipient, ed25519.PublicKeySize)
	if err != nil {
		return nil, nil, err
	}
	var checkpoint ed25519.PublicKey
	if c.checkpointKey != "" {
		checkpoint, err = backupKeyBytes(c.checkpointKey, ed25519.PublicKeySize)
		if err != nil {
			return nil, nil, err
		}
	}
	var reader string
	if c.checkpointDSN != "" {
		raw, err := readPrivateAPISecret(c.checkpointDSN, 4096)
		if err != nil {
			return nil, nil, localKeyRestoreFailure(err)
		}
		reader = strings.TrimSpace(string(raw))
		clear(raw)
		if !postgres.SameRestoreDatabase(dsn, reader) {
			return nil, nil, errcode.REQ006
		}
	}
	identity, err := readPrivateAPISecret(c.key, 8192)
	if err != nil {
		return nil, nil, localKeyRestoreFailure(err)
	}
	recovery := secretvalue.New([]byte(strings.TrimSpace(string(identity))))
	clear(identity)
	if _, err := backup.CheckpointRecipient(recovery); err != nil {
		recovery.Destroy()
		return nil, nil, errcode.REQ006
	}
	runner := archiveVerification{
		archive: archive, public: key, restore: tool, recovery: recovery,
		rehearse: func(ctx context.Context, restore, verify func(context.Context) error) error {
			return postgres.OnEmptyBackupTarget(ctx, dsn, c.passfile, reader, restore, verify)
		},
		checkpoint: func(ctx context.Context, installation work.ID, expected ports.BackupDatabaseEvidence) (postgres.CheckpointKeyRef, error) {
			return postgres.VerifyRehearsedBackup(ctx, dsn, reader, c.passfile, installation, checkpoint, expected)
		},
	}
	if c.keyTarget != "" && c.masterKit != "" && c.keyAPI > 0 {
		files := secretKeyFilesIn(c.keyTarget, c.keyAPI, int(c.uid))
		runner.keys = func(ctx context.Context, keys backup.KeyFiles) error {
			return files.restoreKeys(ctx, c.masterKit, keys)
		}
	}
	return runner.execute, recovery.Destroy, nil
}

func backupKeyBytes(path string, size int) ([]byte, error) {
	raw, err := readPrivateAPISecret(path, 8192)
	if err != nil {
		return nil, localKeyRestoreFailure(err)
	}
	defer clear(raw)
	key, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(key) != size {
		clear(key)
		return nil, errcode.REQ006
	}
	return key, nil
}

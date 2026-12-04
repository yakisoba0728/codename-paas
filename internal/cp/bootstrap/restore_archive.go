//go:build linux

package bootstrap

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/adapters/backup"
	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/egress"
)

type restoreKit struct {
	BackupIdentity      string          `json:"backup_identity"`
	BackupVerifyKey     string          `json:"backup_verify_key"`
	CheckpointVerifyKey string          `json:"checkpoint_verify_key"`
	MasterKeyFile       string          `json:"master_key_file"`
	TrustFloor          work.Generation `json:"trust_floor"`
}

type restoreArchiveInputs struct {
	kit      restoreKit
	public   ed25519.PublicKey
	dsn      string
	artifact work.Digest
}

func runRestoreStart(ctx context.Context, args []string, output io.Writer) int {
	start, err := parseRestoreStart(args)
	if err != nil {
		_, _ = fmt.Fprintln(output, restoreUsage)
		return reportCheckpointError(output, errcode.CLI001)
	}
	input, err := start.inputs()
	if err != nil {
		return reportRestoreError(output, err)
	}
	installation, err := work.ParseID(os.Getenv("CODENAME_INSTALLATION_ID"))
	if err != nil || installation == (work.ID{}) {
		return reportCheckpointError(output, errcode.REQ006)
	}
	files, err := prepareRecoveryDatabaseFiles(start.databaseLogins)
	if err != nil {
		return reportRestoreError(output, err)
	}
	if !postgres.SameRestoreDatabase(input.dsn, files.admin) {
		_ = os.RemoveAll(files.directory)
		return reportCheckpointError(output, errcode.REQ006)
	}
	startedRotation := false
	err = start.restore(ctx, installation, input, files, &startedRotation)
	if !startedRotation {
		_ = os.RemoveAll(files.directory)
	}
	if err != nil {
		if startedRotation {
			_, _ = fmt.Fprintln(output, "staged database credentials:", files.directory)
		}
		return reportRestoreError(output, err)
	}
	return restoreDatabaseStatus(ctx, output, installation, files, start.drill)
}

func restoreDatabaseStatus(ctx context.Context, output io.Writer, installation work.ID, files recoveryDatabaseFiles, drill bool) int {
	status, err := rotatedRecoveryStatus(ctx, installation, files)
	if err != nil {
		_, _ = fmt.Fprintln(output, "staged database credentials:", files.directory)
		return reportCheckpointError(output, postgres.BackupDatabaseFailure(err))
	}
	err = json.NewEncoder(output).Encode(struct {
		recovery.Status
		DatabaseCredentials string `json:"databaseCredentials"`
		Drill               bool   `json:"drill"`
	}{status, files.directory, drill})
	if err != nil {
		return reportRestoreError(output, err)
	}
	return 0
}

func (s restoreStart) inputs() (restoreArchiveInputs, error) {
	var input restoreArchiveInputs
	digest := strings.TrimPrefix(s.from, "sha256:")
	n, err := hex.Decode(input.artifact[:], []byte(digest))
	if err != nil || n != len(input.artifact) || input.artifact.String() != digest {
		return input, errcode.REQ006
	}
	raw, err := readSecretKeyFile(s.kit, 0, protectedFileLimit)
	if err != nil {
		return input, localKeyRestoreFailure(err)
	}
	defer clear(raw)
	if json.Unmarshal(raw, &input.kit) != nil || !validRestoreIdentity(input.kit.BackupIdentity) {
		return input, errcode.REQ006
	}
	input.public, err = hex.DecodeString(input.kit.BackupVerifyKey)
	if err != nil || len(input.public) != ed25519.PublicKeySize {
		return input, errcode.REQ006
	}
	if input.kit.CheckpointVerifyKey != "" {
		root, err := hex.DecodeString(input.kit.CheckpointVerifyKey)
		if err != nil || len(root) != ed25519.PublicKeySize {
			return input, errcode.REQ006
		}
	}
	dsn, err := readPrivateAPISecret(s.dsn, 4096)
	if err != nil {
		return input, localKeyRestoreFailure(err)
	}
	defer clear(dsn)
	input.dsn = strings.TrimSpace(string(dsn))
	return input, nil
}

func validRestoreIdentity(value string) bool {
	identity := secretvalue.New([]byte(value))
	defer identity.Destroy()
	_, err := backup.CheckpointRecipient(identity)
	return err == nil
}

func reportRestoreError(output io.Writer, err error) int {
	if !errors.Is(err, errcode.Of(err)) {
		err = errcode.New(errcode.PLATFORM001, err)
	}
	return reportCheckpointError(output, err)
}

func (s restoreStart) restore(ctx context.Context, installation work.ID, input restoreArchiveInputs,
	files recoveryDatabaseFiles, startedRotation *bool,
) error {
	archive, organization, release, err := s.openArchive(installation)
	if err != nil {
		return err
	}
	defer release()
	return s.importArchive(ctx, installation, input, files, startedRotation, archive, organization)
}

func (s restoreStart) importArchive(ctx context.Context, installation work.ID, input restoreArchiveInputs,
	files recoveryDatabaseFiles, startedRotation *bool, archive *backup.Archive, organization work.ID,
) error {
	recoveryKey := secretvalue.New([]byte(input.kit.BackupIdentity))
	defer recoveryKey.Destroy()
	manifest, err := archive.LoadManifest(ctx, input.artifact, installation, input.public, recoveryKey)
	if err != nil {
		return verificationFailure(err)
	}
	if !validBackupScope(manifest, organization) {
		return errcode.BACKUP001
	}
	tool, err := backup.NewPostgres(s.tool, s.tool, s.scratch, input.dsn, s.passfile, 20*time.Minute)
	if err != nil {
		return backupLocalInputFailure(err)
	}
	var staged backup.KeyFiles
	defer func() {
		clear(staged.Wrapped)
		clear(staged.Recipients)
	}()
	keyFiles, err := s.prepareArchivedKeys(manifest, input.kit)
	if err != nil {
		return errcode.New(errcode.REQ006, err)
	}
	return postgres.OnImportedBackupTarget(ctx, input.dsn, s.passfile, func(ctx context.Context) error {
		return applyBackupArchive(ctx, archive, manifest, installation, input.public, recoveryKey, tool, &staged)
	}, func(ctx context.Context) error {
		if err := validateRestoredCheckpointKey(ctx, files.admin, installation, input.kit, staged.CheckpointSigning); err != nil {
			return err
		}
		if manifest.KeyFiles != nil {
			if err := keyFiles.restoreKeys(ctx, input.kit.MasterKeyFile, staged); err != nil {
				return err
			}
		}
		*startedRotation = true
		if err := postgres.RotateRestoredLogins(ctx, files.admin, installation, input.kit.TrustFloor, files.logins); err != nil {
			return postgres.BackupDatabaseFailure(err)
		}
		return nil
	}, postgres.RestoreLoginPlan{AdminDSN: files.admin, Logins: files.logins, Evidence: manifest.Database}, s.dbaPrepared)
}

func (s restoreStart) prepareArchivedKeys(manifest backup.Manifest, kit restoreKit) (SecretKeyFiles, error) {
	if manifest.KeyFiles == nil {
		return SecretKeyFiles{}, nil
	}
	if !filepath.IsAbs(s.keyDir) || !validRoleOwners(s.apiUID, s.workerUID) || kit.MasterKeyFile == "" {
		return SecretKeyFiles{}, errSecretKeyConfiguration
	}
	return secretKeyFilesIn(s.keyDir, s.apiUID, s.workerUID), nil
}

func (s restoreStart) openArchive(installation work.ID) (*backup.Archive, work.ID, func(), error) {
	var credential backupArchiveCredential
	raw, err := readSecretKeyFile(s.storage, 0, protectedFileLimit)
	if err != nil {
		return nil, work.ID{}, nil, localKeyRestoreFailure(err)
	}
	defer clear(raw)
	if json.Unmarshal(raw, &credential) != nil || credential.Installation != installation || credential.Organization == (work.ID{}) {
		return nil, work.ID{}, nil, errcode.REQ006
	}
	objects, release, err := openBackupStorage(egress.New(), credential.Endpoint, credential.Bucket, credential.Prefix, credential.backupStorageCredential)
	if err != nil {
		return nil, work.ID{}, nil, errcode.New(errcode.REQ006, err)
	}
	archive, err := backup.NewArchive(objects, s.scratch, 32<<30)
	if err != nil {
		release()
		return nil, work.ID{}, nil, backupLocalInputFailure(err)
	}
	return archive, credential.Organization, release, nil
}

func validateRestoredCheckpointKey(ctx context.Context, dsn string, installation work.ID, kit restoreKit, wrapped []byte) error {
	root, _ := hex.DecodeString(kit.CheckpointVerifyKey)
	key, err := postgres.VerifyArchivedCheckpointKey(ctx, dsn, installation, root)
	if err != nil {
		return verificationFailure(err)
	}
	identity := secretvalue.New([]byte(kit.BackupIdentity))
	defer identity.Destroy()
	if err := verifyArchivedCheckpointWrap(key, identity, wrapped); err != nil {
		return errcode.BACKUP001
	}
	if len(wrapped) == 0 && len(root) != ed25519.PublicKeySize {
		return nil
	}
	recipient, err := backup.CheckpointRecipient(identity)
	if err != nil {
		return verificationFailure(err)
	}
	err = withCheckpointKeyFiles(func(_ checkpointKeyFiles) error {
		return publishRestoredKeyFile(verifiedCheckpointRecipient, 0, []byte(recipient), recipientKeyLimit)
	})
	if err != nil {
		return localKeyRestoreFailure(err)
	}
	return nil
}

func verifyArchivedCheckpointWrap(key postgres.CheckpointKeyRef, identity secretvalue.Value, wrapped []byte) error {
	if (len(key.Public) != 0) != (len(wrapped) != 0) {
		return backup.ErrIntegrity
	}
	if len(wrapped) == 0 {
		return nil
	}
	seed, err := backup.OpenCheckpointKey(wrapped, identity, archiveCheckpointRef(key))
	clear(seed)
	if err != nil {
		return backup.ErrIntegrity
	}
	return nil
}

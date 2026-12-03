//go:build linux

package bootstrap

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/adapters/backup"
	"github.com/codename-dev/codename/internal/adapters/postgres"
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
		return 2
	}
	input, err := start.inputs()
	if err != nil {
		return reportCheckpointError(output, err)
	}
	return withLocalRestore(ctx, output, func(ctx context.Context, _ *postgres.Store, service *postgres.RecoveryStore, installation work.ID) error {
		if err := start.restore(ctx, service, installation, input); err != nil {
			return err
		}
		if start.drill {
			_, _ = fmt.Fprintln(output, "restore drill target remains isolated")
		}
		return writeRestoreStatus(output, service, ctx, installation)
	})
}

func (s restoreStart) inputs() (restoreArchiveInputs, error) {
	var input restoreArchiveInputs
	digest := strings.TrimPrefix(s.from, "sha256:")
	n, err := hex.Decode(input.artifact[:], []byte(digest))
	if err != nil || n != len(input.artifact) || input.artifact.String() != digest {
		return input, errUsage
	}
	raw, err := readKeyFile(s.kit, 0)
	if err != nil {
		return input, errcode.BACKUP001
	}
	defer clear(raw)
	if json.Unmarshal(raw, &input.kit) != nil || input.kit.BackupIdentity == "" {
		return input, errcode.BACKUP001
	}
	input.public, err = hex.DecodeString(input.kit.BackupVerifyKey)
	if err != nil || len(input.public) != ed25519.PublicKeySize {
		return input, errcode.BACKUP001
	}
	return readRestoreConnections(s.dsn, input)
}

func readRestoreConnections(path string, input restoreArchiveInputs) (restoreArchiveInputs, error) {
	dsn, err := readAPISecret(path, 4096)
	if err != nil {
		return input, errcode.BACKUP001
	}
	defer clear(dsn)
	recovery, err := readAPISecret(os.Getenv("CODENAME_RECOVERY_DATABASE_DSN_FILE"), 4096)
	if err != nil {
		return input, errcode.BACKUP001
	}
	defer clear(recovery)
	input.dsn = strings.TrimSpace(string(dsn))
	if !postgres.SameRestoreDatabase(input.dsn, strings.TrimSpace(string(recovery))) {
		return input, errcode.BACKUP001
	}
	return input, nil
}

func (s restoreStart) restore(ctx context.Context, service *postgres.RecoveryStore, installation work.ID, input restoreArchiveInputs) error {
	archive, organization, release, err := s.openArchive(installation)
	if err != nil {
		return err
	}
	defer release()
	recoveryKey := secretvalue.New([]byte(input.kit.BackupIdentity))
	defer recoveryKey.Destroy()
	manifest, err := archive.LoadManifest(ctx, input.artifact, installation, input.public, recoveryKey)
	if err != nil || manifest.Organization != nil && *manifest.Organization != organization {
		return errcode.BACKUP001
	}
	tool, err := backup.NewPostgres(s.tool, s.tool, s.scratch, input.dsn, s.passfile, 20*time.Minute)
	if err != nil {
		return err
	}
	return postgres.OnImportedBackupTarget(ctx, input.dsn, s.passfile, func(ctx context.Context) error {
		return s.restoreDatabase(ctx, installation, input, archive, manifest, recoveryKey, tool)
	}, func(ctx context.Context) error {
		return service.LockImportedArchive(ctx, installation, input.kit.TrustFloor)
	}, s.dbaPrepared)
}

func (s restoreStart) restoreDatabase(ctx context.Context, installation work.ID, input restoreArchiveInputs,
	archive *backup.Archive, manifest backup.Manifest, recoveryKey secretvalue.Value, tool *backup.Postgres,
) error {
	if manifest.KeyFiles == nil {
		return archive.Restore(ctx, manifest, installation, input.public, recoveryKey, tool)
	}
	if !filepath.IsAbs(s.keyDir) || s.apiUID <= 0 || s.workerUID <= 0 || s.apiUID == s.workerUID || input.kit.MasterKeyFile == "" {
		return errSecretKeyFiles
	}
	files := secretKeyFiles{
		master: filepath.Join(s.keyDir, "secret-master-key"), wrapped: filepath.Join(s.keyDir, "secret-wrapped-keys.json"),
		recipients: filepath.Join(s.keyDir, "secret-recipients.json"), workerUID: s.workerUID, apiUID: s.apiUID,
	}
	return archive.RestoreWithKeyFiles(ctx, manifest, installation, input.public, recoveryKey, tool,
		func(ctx context.Context, keys backup.KeyFiles) error {
			return files.restoreKeys(ctx, input.kit.MasterKeyFile, keys)
		})
}

func (s restoreStart) openArchive(installation work.ID) (*backup.Archive, work.ID, func(), error) {
	var credential backupArchiveCredential
	raw, err := readKeyFile(s.storage, 0)
	if err != nil {
		return nil, work.ID{}, nil, errcode.BACKUP001
	}
	defer clear(raw)
	if json.Unmarshal(raw, &credential) != nil || credential.Installation != installation || credential.Organization == (work.ID{}) {
		return nil, work.ID{}, nil, errcode.BACKUP001
	}
	objects, release, err := openBackupStorage(egress.New(), credential.Endpoint, credential.Bucket, credential.Prefix, credential.backupStorageCredential)
	if err != nil {
		return nil, work.ID{}, nil, err
	}
	archive, err := backup.NewArchive(objects, s.scratch, 32<<30)
	if err != nil {
		release()
		return nil, work.ID{}, nil, err
	}
	return archive, credential.Organization, release, nil
}

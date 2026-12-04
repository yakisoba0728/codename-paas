//go:build linux && integration

package bootstrap

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/backup"
	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
)

type privilegedRestoreFixture struct {
	Objects checkpointArchiveObjects
	Ref     postgres.CheckpointKeyRef
	Org     work.ID
	Digest  work.Digest
	Kit     restoreKit
	Admin   string
	Writer  string
}

const privilegedRestoreInput = "/tmp/checkpoint-restore-input"

func runPrivilegedRestoreFixture(t *testing.T, ctx context.Context, node testkit.PostgresRootProcess, source, migrator *url.URL,
	objects checkpointArchiveObjects, identity secretvalue.Value, public, root ed25519.PublicKey,
	ref postgres.CheckpointKeyRef, org work.ID, digest work.Digest, master []byte,
) {
	t.Helper()
	recovery := checkpointFixtureLogin(t, ctx, source, "recovery")
	checkpointFixtureSQL(t, ctx, source, "GRANT CONNECT ON DATABASE codename_test TO rehearsal_recovery;")
	const target = "checkpoint_privileged_restore"
	checkpointFixtureSQL(t, ctx, source, "CREATE DATABASE "+target+" TEMPLATE template0;")
	admin, writer := *source, *migrator
	admin.Path, writer.Path = "/"+target, "/"+target
	checkpointFixtureSQL(t, ctx, &admin, testkit.PostgresRoleSQL(t, "../../../db", target, false))
	checkpointFixtureSQL(t, ctx, &admin, "GRANT CONNECT ON DATABASE "+target+" TO rehearsal_migrator;")
	for _, address := range []*url.URL{&admin, &writer, recovery} {
		address.Host = "127.0.0.1:5432"
	}
	const masterPath = "/tmp/checkpoint-restore-master"
	const process = "/tmp/checkpoint-restore.test"
	requireKeyTest(t, node.InstallTestBinary(ctx, process))
	requireKeyTest(t, node.InstallInput(ctx, []byte(recovery.String()), "/tmp/checkpoint-recovery-dsn"))
	requireKeyTest(t, node.InstallInput(ctx, master, masterPath))
	requireKeyTest(t, identity.Reveal(func(raw []byte) error {
		fixture := privilegedRestoreFixture{objects, ref, org, digest, restoreKit{
			BackupIdentity: string(raw), BackupVerifyKey: hex.EncodeToString(public),
			CheckpointVerifyKey: hex.EncodeToString(root), MasterKeyFile: masterPath,
		}, admin.String(), writer.String()}
		data, err := json.Marshal(fixture)
		if err != nil {
			return err
		}
		defer clear(data)
		return node.InstallInput(ctx, data, privilegedRestoreInput)
	}))
	for _, args := range [][]string{
		{"mkdir", "-m", "0755", "/etc/codename"},
		{"useradd", "--no-create-home", "codename-signer"},
		{process, "-test.v", "-test.run=^TestPrivilegedRestoreProcess$"},
	} {
		status, output, err := node.Run(ctx, args,
			[]string{"CODENAME_TEST_PRIVILEGED_RESTORE=1", "CODENAME_RECOVERY_DATABASE_DSN_FILE=/tmp/checkpoint-recovery-dsn"})
		requireKeyTest(t, err)
		t.Logf("%s", output)
		if status != 0 {
			t.Fatalf("privileged restore fixture command %s exited %d", args[0], status)
		}
	}
}

func TestPrivilegedRestoreProcess(t *testing.T) {
	if os.Getenv("CODENAME_TEST_PRIVILEGED_RESTORE") != "1" {
		return
	}
	raw, err := os.ReadFile(privilegedRestoreInput)
	requireKeyTest(t, err)
	defer clear(raw)
	var fixture privilegedRestoreFixture
	requireKeyTest(t, json.Unmarshal(raw, &fixture))
	verify, err := hex.DecodeString(fixture.Kit.BackupVerifyKey)
	requireKeyTest(t, err)
	root, err := hex.DecodeString(fixture.Kit.CheckpointVerifyKey)
	requireKeyTest(t, err)

	t.Run("checkpoint-private-scratch", func(t *testing.T) {
		var scratch string
		err := withCheckpointKeyFiles(func(files checkpointKeyFiles) error {
			err := files.restore(t.Context(), fixture.Ref.Installation, fixture.Digest, fixture.Kit, verify, root,
				func(input restoreStart, _ work.ID) (*backup.Archive, work.ID, func(), error) {
					scratch = input.scratch
					archive, err := backup.NewArchive(fixture.Objects, scratch, 16<<20)
					return archive, fixture.Org, func() {}, err
				})
			if err != nil {
				return err
			}
			files.recipient, err = recoveryKitRecipient(fixture.Kit)
			if err != nil {
				return err
			}
			return files.Check(fixture.Ref)
		})
		requireKeyTest(t, err)
		info, err := os.Stat(checkpointKeysPath)
		requireKeyTest(t, err)
		if info.Mode().Perm() != 0o710 {
			t.Fatalf("checkpoint key directory mode = %o", info.Mode().Perm())
		}
		if _, err := os.Stat(scratch); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("archive scratch directory remained after key restore: %v", err)
		}
	})

	t.Run("restore-scratch-output", func(t *testing.T) {
		dir := t.TempDir()
		requireKeyTest(t, os.Chmod(dir, 0o750))
		credential := backupArchiveCredential{
			Installation: fixture.Ref.Installation, Organization: fixture.Org, Endpoint: "https://s3.example.test",
			Bucket: "archive-bucket", Prefix: "archives",
			backupStorageCredential: backupStorageCredential{Region: "us-east-1", AccessKeyID: "fixture", SecretKey: "fixture"},
		}
		raw, err := json.Marshal(credential)
		requireKeyTest(t, err)
		path := filepath.Join(dir, "archive-credential")
		requireKeyTest(t, os.WriteFile(path, raw, 0o400))
		_, _, _, err = (restoreStart{storage: path, scratch: dir}).openArchive(fixture.Ref.Installation)
		assertBackupCLIError(t, err, errcode.WORK002)
		if !errors.Is(err, backup.ErrManifest) {
			t.Fatalf("restore did not reach archive initialization: %v", err)
		}
	})

	t.Run("restore-key-files-output", func(t *testing.T) {
		dir := t.TempDir()
		requireKeyTest(t, os.Chmod(dir, 0o700))
		archive, err := backup.NewArchive(fixture.Objects, dir, 16<<20)
		requireKeyTest(t, err)
		writer, err := url.Parse(fixture.Writer)
		requireKeyTest(t, err)
		dsn, passfile := checkpointFixtureConnection(t, writer)
		start := restoreStart{scratch: dir, passfile: passfile, keyDir: filepath.Join(dir, "keys"),
			tool: "/usr/lib/postgresql/18/bin/pg_restore", apiUID: 21002, workerUID: 21001, dbaPrepared: true}
		requireKeyTest(t, os.Mkdir(start.keyDir, 0o700))
		input := restoreArchiveInputs{artifact: fixture.Digest, public: verify, kit: fixture.Kit, dsn: dsn}
		previous := map[string]string{"backup": "rehearsal_backup", "migrator": "rehearsal_migrator", "recovery": "rehearsal_recovery"}
		files := recoveryDatabaseFiles{admin: fixture.Admin, logins: checkpointRestoreLogins(previous)}
		var startedRotation bool
		err = start.importArchive(t.Context(), fixture.Ref.Installation, input, files, &startedRotation, archive, fixture.Org)
		assertBackupCLIError(t, err, errcode.WORK002)
		if !errors.Is(err, errSecretKeyConfiguration) {
			t.Fatalf("restore did not reach the storage key comparison: %v", err)
		}
		copied, err := os.ReadDir(start.keyDir)
		requireKeyTest(t, err)
		if startedRotation || len(copied) != 0 {
			t.Fatal("restore published mismatched key files or began rotating database logins")
		}
		admin, err := url.Parse(fixture.Admin)
		requireKeyTest(t, err)
		if checkpointFixtureSQL(t, t.Context(), admin, "SELECT to_regnamespace('codename') IS NOT NULL;") != "t" {
			t.Fatal("key file mismatch was not reached after applying the dump")
		}
	})
}

func assertBackupCLIError(t *testing.T, err error, want errcode.Code) {
	t.Helper()
	var output bytes.Buffer
	if status := reportCheckpointError(&output, err); status != 1 || output.String() != want.Error()+"\n" || !errors.Is(err, want) {
		t.Errorf("restore error = %v, CLI status = %d, output = %q, want %v with no internal error", err, status, output.String(), want)
	}
}

func recoveryKitRecipient(kit restoreKit) (string, error) {
	secret := secretvalue.New([]byte(kit.BackupIdentity))
	defer secret.Destroy()
	return backup.CheckpointRecipient(secret)
}

func checkpointRestoreLogins(previous map[string]string) []postgres.LoginReplacement {
	roles := []string{"api", "worker", "signer", "gateway", "recovery", "backup", "migrator"}
	logins := make([]postgres.LoginReplacement, 0, len(roles))
	for _, role := range roles {
		logins = append(logins, postgres.LoginReplacement{
			Base: "codename_" + role, Previous: previous[role], Login: "new_" + role, Password: rand.Text(),
		})
	}
	return logins
}

func mismatchedRestoreKeys(t *testing.T) (backup.KeyFiles, []byte) {
	t.Helper()
	public, master, err := secrets.GenerateMasterKey()
	requireKeyTest(t, err)
	defer master.Destroy()
	var rawMaster []byte
	requireKeyTest(t, master.Reveal(func(raw []byte) error {
		rawMaster = bytes.Clone(raw)
		return nil
	}))
	var entries []secrets.WrappedStorageKey
	recipients := make(map[ports.SecretPurpose]string)
	for _, purpose := range ports.SecretPurposes() {
		public, entry, err := newStorageKey(public, purpose)
		requireKeyTest(t, err)
		entries = append(entries, entry)
		recipients[purpose] = public
	}
	wrapped, err := MarshalSecretKeyManifest(entries)
	requireKeyTest(t, err)
	recipients["runtime"], recipients["build"] = recipients["build"], recipients["runtime"]
	return backup.KeyFiles{Wrapped: wrapped, Recipients: marshalKeyTest(t, recipients)}, rawMaster
}

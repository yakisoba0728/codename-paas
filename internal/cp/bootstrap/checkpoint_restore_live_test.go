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
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/backup"
	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

type privilegedRestoreFixture struct {
	Objects checkpointArchiveObjects
	Ref     postgres.CheckpointKeyRef
	Org     work.ID
	Digests privilegedRestoreDigests
	Kit     restoreKit
	Admin   string
	Writer  string
	Reader  string
}

type privilegedRestoreDigests struct {
	Valid, KeyRecovery, MismatchedRecipients, WrongCheckpoint work.Digest
}

const privilegedRestoreInput = "/tmp/checkpoint-restore-input"

func runPrivilegedRestoreFixture(t *testing.T, ctx context.Context, node testkit.PostgresRootProcess, source, migrator, reader *url.URL,
	objects checkpointArchiveObjects, identity secretvalue.Value, public, root ed25519.PublicKey,
	ref postgres.CheckpointKeyRef, org work.ID, digests privilegedRestoreDigests, master []byte,
) {
	t.Helper()
	recovery := checkpointFixtureLogin(t, ctx, source, "recovery")
	checkpointFixtureSQL(t, ctx, source, "GRANT CONNECT ON DATABASE codename_test TO rehearsal_recovery;")
	const target = "checkpoint_privileged_restore"
	checkpointFixtureSQL(t, ctx, source, "CREATE DATABASE "+target+" TEMPLATE template0;")
	admin, writer, backupLogin := *source, *migrator, *reader
	admin.Path, writer.Path, backupLogin.Path = "/"+target, "/"+target, "/"+target
	checkpointFixtureSQL(t, ctx, &admin, testkit.PostgresRoleSQL(t, "../../../db", target, false))
	checkpointFixtureSQL(t, ctx, &admin, "GRANT CONNECT ON DATABASE "+target+" TO rehearsal_migrator;")
	for _, address := range []*url.URL{&admin, &writer, &backupLogin, recovery} {
		address.Host = "127.0.0.1:5432"
	}
	const masterPath = "/tmp/checkpoint-restore-master"
	const process = "/tmp/checkpoint-restore.test"
	requireKeyTest(t, node.InstallTestBinary(ctx, process))
	requireKeyTest(t, node.InstallInput(ctx, []byte(recovery.String()), "/tmp/checkpoint-recovery-dsn"))
	requireKeyTest(t, node.InstallInput(ctx, master, masterPath))
	requireKeyTest(t, identity.Reveal(func(raw []byte) error {
		fixture := privilegedRestoreFixture{objects, ref, org, digests, restoreKit{
			BackupIdentity: string(raw), BackupVerifyKey: hex.EncodeToString(public),
			CheckpointVerifyKey: hex.EncodeToString(root), MasterKeyFile: masterPath,
		}, admin.String(), writer.String(), backupLogin.String()}
		data, err := json.Marshal(fixture)
		if err != nil {
			return err
		}
		defer clear(data)
		return node.InstallInput(ctx, data, privilegedRestoreInput)
	}))
	restoreCommand := []string{"timeout", "--signal=KILL", "120s", process, "-test.v", "-test.run=^TestPrivilegedRestoreProcess$"}
	profile := os.Getenv("CN_TEST_BACKUP_REHEARSAL_CHILD_PROFILE")
	const containerProfile = "/tmp/checkpoint-restore-coverage.out"
	if profile != "" {
		restoreCommand = append(restoreCommand, "-test.coverprofile="+containerProfile)
	}
	for _, args := range [][]string{
		{"mkdir", "-m", "0755", "/etc/codename"},
		{"useradd", "--no-create-home", "codename-signer"},
		{"mkfifo", "-m", "400", "/tmp/checkpoint-dsn-fifo"},
		{"ln", "-s", "/tmp/checkpoint-recovery-dsn", "/tmp/checkpoint-dsn-link"},
		restoreCommand,
	} {
		status, output, err := node.Run(ctx, args,
			[]string{"CODENAME_TEST_PRIVILEGED_RESTORE=1", "CODENAME_RECOVERY_DATABASE_DSN_FILE=/tmp/checkpoint-recovery-dsn"})
		requireKeyTest(t, err)
		t.Logf("%s", output)
		if status != 0 {
			t.Fatalf("privileged restore fixture command %s exited %d", args[0], status)
		}
	}
	if profile != "" {
		status, output, err := node.Run(ctx, []string{"cat", containerProfile}, nil)
		requireKeyTest(t, err)
		if status != 0 {
			t.Fatalf("read privileged restore coverage: exit %d", status)
		}
		requireKeyTest(t, os.WriteFile(profile, output, 0600))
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

	t.Run("archive-setup", testPrivilegedArchiveSetup)
	t.Run("database-preflight-advice", func(t *testing.T) { assertRestorePreflightAdvice(t, fixture) })

	t.Run("checkpoint-private-scratch", func(t *testing.T) {
		var scratch string
		err := withCheckpointKeyFiles(func(files checkpointKeyFiles) error {
			err := files.restore(t.Context(), fixture.Ref.Installation, fixture.Digests.Valid, fixture.Kit, verify, root,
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
		assertBackupCLIError(t, err, errcode.REQ006, 1)
	})

	t.Run("checkpoint-invalid-key-files", func(t *testing.T) {
		corrupted := false
		prefix := "archives/" + fixture.Digests.Valid.String() + "/key-files"
		for path, part := range fixture.Objects {
			if strings.HasPrefix(path, prefix) {
				part[0] ^= 1
				corrupted = true
				t.Cleanup(func() { part[0] ^= 1 })
			}
		}
		if !corrupted {
			t.Fatal("fixture did not contain the encrypted key files")
		}
		assertBackupCLIError(t, restoreCheckpointFixture(t.Context(), fixture, fixture.Digests.Valid, verify, root), errcode.BACKUP001, 1)
	})
	t.Run("checkpoint-wrong-wrapped-key", func(t *testing.T) {
		assertBackupCLIError(t, restoreCheckpointFixture(t.Context(), fixture, fixture.Digests.WrongCheckpoint, verify, root), errcode.BACKUP001, 1)
	})
	t.Run("checkpoint-archive-unavailable", func(t *testing.T) {
		assertBackupCLIError(t, restoreCheckpointFixture(t.Context(), fixture, work.Digest{1}, verify, root), errcode.WORK002, 8)
	})
	t.Run("checkpoint-key-object-unavailable", func(t *testing.T) {
		path := "archives/" + fixture.Digests.Valid.String() + "/key-files/0"
		part := fixture.Objects[path]
		if len(part) == 0 {
			t.Fatal("fixture has no key object to withhold")
		}
		delete(fixture.Objects, path)
		t.Cleanup(func() { fixture.Objects[path] = part })
		assertBackupCLIError(t, restoreCheckpointFixture(t.Context(), fixture, fixture.Digests.Valid, verify, root), errcode.WORK002, 8)
	})
	t.Run("checkpoint-recovery-dsn-input-without-database-evidence", func(t *testing.T) {
		for _, path := range []string{"/tmp/checkpoint-dsn-fifo", "/tmp/checkpoint-dsn-link"} {
			t.Run(filepath.Base(path), func(t *testing.T) {
				t.Setenv("CODENAME_RECOVERY_DATABASE_DSN_FILE", path)
				assertBackupCLIError(t, restoreCheckpointFixture(t.Context(), fixture, fixture.Digests.KeyRecovery, verify, root), errcode.REQ006, 1)
			})
		}
	})
	t.Run("rehearsal-key-files-output", func(t *testing.T) {
		assertRehearsalKeyMismatch(t, fixture, verify, root)
	})

	for _, item := range []struct {
		name, master, keyDir string
		digest               work.Digest
		want                 errcode.Code
		exit                 int
	}{
		{"restore-key-files-output", fixture.Kit.MasterKeyFile, "", fixture.Digests.MismatchedRecipients, errcode.BACKUP001, 1},
		{"restore-master-file-missing", "/tmp/nonexistent-recovery-master", "", fixture.Digests.Valid, errcode.REQ006, 1},
		{"restore-key-file-write", fixture.Kit.MasterKeyFile, "/sys", fixture.Digests.Valid, errcode.PLATFORM001, 9},
	} {
		t.Run(item.name, func(t *testing.T) {
			checkRestoreKeyFailure(t, fixture, verify, item.master, item.keyDir, item.digest, item.want, item.exit)
		})
	}
}

func testPrivilegedArchiveSetup(t *testing.T) {
	for _, args := range [][]string{
		{"restore", "--from"},
		{"backup", "verify"},
		{"checkpoint", "key", "restore"},
	} {
		var output bytes.Buffer
		if status := Run(t.Context(), args, &output); status != 2 || !strings.HasSuffix(output.String(), errcode.CLI001.Error()+"\n") {
			t.Errorf("%v returned %d, %q, want %s and exit 2", args, status, output.String(), errcode.CLI001)
		}
	}
	execute := func(context.Context, ports.BackupArchiveRequest) (ports.BackupArchiveResult, error) {
		t.Error("invalid socket setup reached the archive executor")
		return ports.BackupArchiveResult{}, nil
	}
	assertBackupCLIError(t, verificationFailure(cpipc.ServeBackupArchive(t.Context(), "relative.sock", 1001, execute)), errcode.REQ006, 1)
	dir := t.TempDir()
	requireKeyTest(t, os.Chmod(dir, 0o700))
	path := filepath.Join(dir, "occupied.sock")
	requireKeyTest(t, os.WriteFile(path, nil, 0o600))
	assertBackupCLIError(t, verificationFailure(cpipc.ServeBackupArchive(t.Context(), path, 1001, execute)), errcode.PLATFORM001, 9)
}

func assertRestorePreflightAdvice(t *testing.T, fixture privilegedRestoreFixture) {
	t.Helper()
	ctx := t.Context()
	admin, err := url.Parse(fixture.Admin)
	requireKeyTest(t, err)
	writer, err := url.Parse(fixture.Writer)
	requireKeyTest(t, err)
	dsn, passfile := checkpointFixtureConnection(t, writer)
	doNotRun := func(context.Context) error {
		t.Error("preflight failure reached dump application or login rotation")
		return nil
	}
	logins := checkpointRestoreLogins(map[string]string{
		"backup": "rehearsal_backup", "migrator": "rehearsal_migrator", "recovery": "rehearsal_recovery",
	})
	plan := postgres.RestoreLoginPlan{AdminDSN: fixture.Admin, Logins: logins, Evidence: &ports.BackupDatabaseEvidence{}}
	for _, tc := range []struct {
		name, apply, undo, advice string
		code                      errcode.Code
	}{
		{"missing SET role", "REVOKE codename_migrator FROM rehearsal_migrator",
			"GRANT codename_migrator TO rehearsal_migrator WITH INHERIT FALSE, SET TRUE",
			"복원 로그인에 codename_migrator SET 멤버십이 없습니다. DBA가 멤버십을 부여하세요.", errcode.BACKUP001},
		{"missing CONNECT", "REVOKE CONNECT ON DATABASE checkpoint_privileged_restore FROM rehearsal_migrator",
			"GRANT CONNECT ON DATABASE checkpoint_privileged_restore TO rehearsal_migrator",
			"복원 로그인에 대상 DB의 CONNECT 권한이 없습니다. DB 소유자 또는 DBA가 권한을 부여하세요.", errcode.BACKUP001},
		{"public TEMP", "GRANT TEMP ON DATABASE checkpoint_privileged_restore TO PUBLIC",
			"REVOKE TEMP ON DATABASE checkpoint_privileged_restore FROM PUBLIC",
			"PUBLIC에 대상 DB의 TEMP 권한이 남아 있습니다. DB 소유자 또는 DBA가 권한을 회수하세요.", errcode.BACKUP001},
		{"authentication denied", "ALTER ROLE rehearsal_migrator NOLOGIN",
			"ALTER ROLE rehearsal_migrator LOGIN",
			"대상 DB가 복원 로그인의 인증을 거부했습니다. DBA가 로그인과 인증 설정을 확인하세요.", errcode.REQ006},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkpointFixtureSQL(t, ctx, admin, tc.apply)
			t.Cleanup(func() { checkpointFixtureSQL(t, ctx, admin, tc.undo) })
			err := postgres.OnImportedBackupTarget(ctx, dsn, passfile, doNotRun, doNotRun, plan, true)
			var output bytes.Buffer
			want := tc.code.Error() + "\n" + tc.advice + "\n"
			if status := reportCheckpointError(&output, err); status != 1 || output.String() != want {
				t.Fatalf("preflight output = %q, exit = %d, want %q, exit 1", output.String(), status, want)
			}
		})
	}
}

func restoreCheckpointFixture(ctx context.Context, fixture privilegedRestoreFixture, digest work.Digest, verify, root ed25519.PublicKey) error {
	return withCheckpointKeyFiles(func(files checkpointKeyFiles) error {
		return files.restore(ctx, fixture.Ref.Installation, digest, fixture.Kit, verify, root,
			func(input restoreStart, _ work.ID) (*backup.Archive, work.ID, func(), error) {
				archive, err := backup.NewArchive(fixture.Objects, input.scratch, 16<<20)
				return archive, fixture.Org, func() {}, err
			})
	})
}

func checkRestoreKeyFailure(t *testing.T, fixture privilegedRestoreFixture, verify ed25519.PublicKey,
	master, keyDir string, digest work.Digest, want errcode.Code, exit int,
) {
	t.Helper()
	dir := t.TempDir()
	requireKeyTest(t, os.Chmod(dir, 0o700))
	archive, err := backup.NewArchive(fixture.Objects, dir, 16<<20)
	requireKeyTest(t, err)
	writer, err := url.Parse(fixture.Writer)
	requireKeyTest(t, err)
	dsn, passfile := checkpointFixtureConnection(t, writer)
	if keyDir == "" {
		keyDir = filepath.Join(dir, "keys")
		requireKeyTest(t, os.Mkdir(keyDir, 0o700))
	}
	start := restoreStart{scratch: dir, passfile: passfile, keyDir: keyDir,
		tool: "/usr/lib/postgresql/18/bin/pg_restore", apiUID: 21002, workerUID: 21001, dbaPrepared: true}
	input := restoreArchiveInputs{artifact: digest, public: verify, kit: fixture.Kit, dsn: dsn}
	input.kit.MasterKeyFile = master
	previous := map[string]string{"backup": "rehearsal_backup", "migrator": "rehearsal_migrator", "recovery": "rehearsal_recovery"}
	files := recoveryDatabaseFiles{admin: fixture.Admin, logins: checkpointRestoreLogins(previous)}
	admin := isolatedKeyRestoreDatabase(t, fixture.Admin)
	var startedRotation bool
	err = start.importArchive(t.Context(), fixture.Ref.Installation, input, files, &startedRotation, archive, fixture.Org)
	assertBackupCLIError(t, err, want, exit)
	if startedRotation {
		t.Fatal("restore began rotating logins after the key file failure")
	}
	keyFiles := secretKeyFilesIn(keyDir, start.apiUID, start.workerUID)
	if !absent(keyFiles.Master, keyFiles.Manifest, keyFiles.Recipients) {
		t.Fatal("restore left key files after the reported failure")
	}
	if checkpointFixtureSQL(t, t.Context(), admin, "SELECT to_regnamespace('codename') IS NOT NULL;") != "t" {
		t.Fatal("key file failure was not reached after applying the dump")
	}
}

func isolatedKeyRestoreDatabase(t *testing.T, dsn string) *url.URL {
	t.Helper()
	admin, err := url.Parse(dsn)
	requireKeyTest(t, err)
	t.Cleanup(func() {
		checkpointFixtureSQL(t, context.WithoutCancel(t.Context()), admin, "DROP SCHEMA codename, codename_queue, codename_migrations CASCADE;")
	})
	return admin
}

func assertRehearsalKeyMismatch(t *testing.T, fixture privilegedRestoreFixture, verify, root ed25519.PublicKey) {
	t.Helper()
	admin := isolatedKeyRestoreDatabase(t, fixture.Admin)
	checkpointFixtureSQL(t, t.Context(), admin, "GRANT CONNECT ON DATABASE checkpoint_privileged_restore TO rehearsal_backup;")
	t.Cleanup(func() {
		checkpointFixtureSQL(t, context.WithoutCancel(t.Context()), admin, "REVOKE CONNECT ON DATABASE checkpoint_privileged_restore FROM rehearsal_backup;")
	})
	writer, err := url.Parse(fixture.Writer)
	requireKeyTest(t, err)
	reader, err := url.Parse(fixture.Reader)
	requireKeyTest(t, err)
	dsn, passfile := checkpointFixtureConnection(t, writer, reader)
	readerDSN := *reader
	readerDSN.User = url.User(reader.User.Username())
	dir := t.TempDir()
	requireKeyTest(t, os.Chmod(dir, 0o700))
	archive, err := backup.NewArchive(fixture.Objects, dir, 16<<20)
	requireKeyTest(t, err)
	identity := secretvalue.New([]byte(fixture.Kit.BackupIdentity))
	defer identity.Destroy()
	digest := fixture.Digests.MismatchedRecipients
	manifest, err := archive.LoadManifest(t.Context(), digest, fixture.Ref.Installation, verify, identity)
	requireKeyTest(t, err)
	executor := archiveVerification{archive: archive, public: verify, recovery: identity, restore: checkpointBackupTool(t, dsn, passfile),
		rehearse: func(ctx context.Context, apply, check func(context.Context) error) error {
			return postgres.OnEmptyBackupTarget(ctx, dsn, passfile, readerDSN.String(), apply, check)
		},
		checkpoint: func(ctx context.Context, installation work.ID, expected ports.BackupDatabaseEvidence) (postgres.CheckpointKeyRef, error) {
			return postgres.VerifyRehearsedBackup(ctx, dsn, readerDSN.String(), passfile, installation, root, expected)
		},
		keys: func(ctx context.Context, keys backup.KeyFiles) error {
			return secretKeyFilesIn(dir, 21002, 21001).restoreKeys(ctx, fixture.Kit.MasterKeyFile, keys)
		},
	}
	_, err = executor.execute(t.Context(), ports.BackupArchiveRequest{
		Installation: fixture.Ref.Installation, Organization: fixture.Org, Artifact: digest, Manifest: manifest.EncryptedDigest,
	})
	assertBackupCLIError(t, err, errcode.BACKUP001, 1)
}

func assertBackupCLIError(t *testing.T, err error, want errcode.Code, exit int, advice ...string) {
	t.Helper()
	var output bytes.Buffer
	expected := want.Error() + "\n"
	for _, line := range advice {
		expected += line + "\n"
	}
	if status := reportCheckpointError(&output, err); status != exit || output.String() != expected || !errors.Is(err, want) {
		t.Errorf("restore error = %v, CLI status = %d, output = %q, want %v and exit %d", err, status, output.String(), want, exit)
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

func mismatchedRestoreKeys(t *testing.T) (backup.KeyFiles, backup.KeyFiles, []byte) {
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
	good := backup.KeyFiles{Wrapped: wrapped, Recipients: marshalKeyTest(t, recipients)}
	recipients["runtime"], recipients["build"] = recipients["build"], recipients["runtime"]
	return good, backup.KeyFiles{Wrapped: wrapped, Recipients: marshalKeyTest(t, recipients)}, rawMaster
}

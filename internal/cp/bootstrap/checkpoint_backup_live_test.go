//go:build linux && integration

package bootstrap

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/backup"
	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
)

func TestBackupRehearsalVerifiesCheckpointArchiveLive(t *testing.T) {
	ctx, sourceDSN, node := testkit.PostgresWithRootProcess(t)
	source, err := url.Parse(sourceDSN)
	requireKeyTest(t, err)
	installCheckpointBackupFixture(t, ctx, source)

	dir := t.TempDir()
	requireKeyTest(t, os.Chmod(dir, 0700))
	objects := checkpointArchiveObjects{}
	archive, err := backup.NewArchive(objects, dir, 16<<20)
	requireKeyTest(t, err)
	recipient, identity, err := backup.GenerateRecoveryKey()
	requireKeyTest(t, err)
	t.Cleanup(identity.Destroy)
	root, rootSign := checkpointSigningFixture(t)
	public, sign := checkpointSigningFixture(t)
	installation, org := work.ID{1}, work.ID{2}
	now := time.Now()
	checkpointFixtureSQL(t, ctx, source, `
		INSERT INTO codename.installations(id,access_profile,isolation_profile,management_origin)
		VALUES (:'install','local','standard','https://fixture.example');
		INSERT INTO codename.organizations(id,installation_id,name) VALUES(:'org',:'install','fixture');
	`, "install="+installation.String(), "org="+org.String())
	backupLogin := checkpointFixtureLogin(t, ctx, source, "backup")
	checkpointFixtureSQL(t, ctx, source, "GRANT CONNECT ON DATABASE codename_test TO rehearsal_backup;")
	passwordless, passfile := checkpointFixtureConnection(t, backupLogin)
	dump := checkpointBackupTool(t, passwordless, passfile)

	createWithoutKeyFiles := func(tool *backup.Postgres) backup.Manifest {
		t.Helper()
		manifest, err := archive.CreateForOrganization(ctx, tool, installation, org, now, recipient, sign)
		requireKeyTest(t, err)
		return manifest
	}
	create := func(tool *backup.Postgres, wrapped []byte) backup.Manifest {
		t.Helper()
		manifest, err := archive.CreateForOrganizationWithKeyFiles(ctx, tool,
			installation, org, now, recipient, sign, func(context.Context) (backup.KeyFiles, error) {
				return backup.KeyFiles{Wrapped: []byte("{}"), Recipients: []byte("{}"), CheckpointSigning: wrapped}, nil
			})
		requireKeyTest(t, err)
		return manifest
	}

	legacy := createWithoutKeyFiles(dump)
	withEvidence := dump.WithSnapshotEvidence(postgres.CaptureBackupEvidence)
	beforeDelegation := createWithoutKeyFiles(withEvidence)
	unscoped, err := archive.Create(ctx, withEvidence, installation, now, recipient, sign)
	requireKeyTest(t, err)
	_, online, err := ed25519.GenerateKey(rand.Reader)
	requireKeyTest(t, err)
	t.Cleanup(func() { clear(online) })
	ref := postgres.CheckpointKeyRef{Installation: installation, Generation: 1, Public: online.Public().(ed25519.PublicKey)}
	delegation, err := recovery.SignCheckpointDelegation(recovery.Head{}, installation, 1, ref.Public, now, rootSign)
	requireKeyTest(t, err)
	addKey := func(purpose string, public ed25519.PublicKey) string {
		t.Helper()
		key := postgres.CheckpointKeyRef{Public: public}
		checkpointFixtureSQL(t, ctx, source, `INSERT INTO codename.trust_keys(installation_id,key_id,purpose,trust_generation,public_key,not_before,expires_at)
			VALUES(:'install',:'key',:'purpose',1,decode(:'public','hex'),:'at',:'at'::timestamptz+interval '1 day');`,
			"install="+installation.String(), "key="+key.ID(), "purpose="+purpose, "public="+hex.EncodeToString(public),
			"at="+delegation.At.Format(time.RFC3339Nano))
		return key.ID()
	}
	rootID := addKey("recovery", root)
	addKey("checkpoint-signing", ref.Public)
	checkpointFixtureSQL(t, ctx, source, `INSERT INTO codename.recovery_checkpoint_entries(installation_id,sequence,trust_generation,
		event_kind,subject_ref,occurred_at,previous_digest,entry_digest,key_id,signature)
		VALUES (:'install',1,1,:'kind',:'subject',:'at',decode(:'previous','hex'),decode(:'digest','hex'),:'key',decode(:'signature','hex'));`,
		"install="+installation.String(), "kind="+string(delegation.Kind), "subject="+string(delegation.Subject),
		"at="+delegation.At.Format(time.RFC3339Nano), "previous="+delegation.Previous.String(),
		"digest="+delegation.Digest.String(), "key="+rootID, "signature="+hex.EncodeToString(delegation.Signature))
	t.Run("archived-key-installation-binding", func(t *testing.T) {
		got, err := postgres.VerifyArchivedCheckpointKey(ctx, source.String(), installation, root)
		requireKeyTest(t, err)
		if got.Installation != ref.Installation || got.Generation != ref.Generation || !got.Public.Equal(ref.Public) {
			t.Fatal("archived checkpoint key does not match the delegation")
		}
		got, err = postgres.VerifyArchivedCheckpointKey(ctx, source.String(), work.ID{3}, root)
		if !errors.Is(err, recovery.ErrCheckpoint) || len(got.Public) != 0 {
			t.Fatalf("wrong installation returned a key or an unexpected error: %v", err)
		}
	})
	t.Run("archived-key-revoked", func(t *testing.T) {
		const change = "UPDATE codename.trust_keys SET revoked_at="
		const key = " WHERE installation_id=:'installation' AND key_id=:'key';"
		params := []string{"installation=" + installation.String(), "key=" + ref.ID()}
		checkpointFixtureSQL(t, ctx, source, change+"clock_timestamp()"+key, params...)
		t.Cleanup(func() { checkpointFixtureSQL(t, ctx, source, change+"NULL"+key, params...) })
		got, err := postgres.VerifyArchivedCheckpointKey(ctx, source.String(), installation, root)
		if !errors.Is(err, recovery.ErrCheckpoint) || len(got.Public) != 0 {
			t.Fatalf("revoked archived delegation returned a key or an unexpected error: %v", err)
		}
	})
	seed := online.Seed()
	defer clear(seed)
	wrapped, err := backup.WrapCheckpointKey(archiveCheckpointRef(ref), seed, recipient)
	requireKeyTest(t, err)
	valid := create(withEvidence, wrapped)
	missing := createWithoutKeyFiles(dump.WithSnapshotEvidence(func(ctx context.Context, dsn string, capture func(context.Context, string) error) (ports.BackupDatabaseEvidence, error) {
		evidence, err := postgres.CaptureBackupEvidence(ctx, dsn, capture)
		evidence.CheckpointSigning = nil
		return evidence, err
	}))
	wrongRows := create(dump.WithSnapshotEvidence(func(ctx context.Context, dsn string, capture func(context.Context, string) error) (ports.BackupDatabaseEvidence, error) {
		evidence, err := postgres.CaptureBackupEvidence(ctx, dsn, capture)
		evidence.Rows[0] ^= 1
		return evidence, err
	}), wrapped)

	wrongRef := ref
	wrongRef.Generation++
	wrongWrap, err := backup.WrapCheckpointKey(archiveCheckpointRef(wrongRef), seed, recipient)
	requireKeyTest(t, err)
	mismatched := create(withEvidence, wrongWrap)
	const globalFunctionACL = "ALTER DEFAULT PRIVILEGES FOR ROLE codename_migrator "
	checkpointFixtureSQL(t, ctx, source, globalFunctionACL+"REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;")
	withGlobalFunctionACL := create(withEvidence, wrapped)
	checkpointFixtureSQL(t, ctx, source, globalFunctionACL+"GRANT EXECUTE ON FUNCTIONS TO PUBLIC;")
	t.Run("capture-missing-default-select", func(t *testing.T) {
		const defaults = "ALTER DEFAULT PRIVILEGES FOR ROLE codename_migrator IN SCHEMA codename_queue "
		checkpointFixtureSQL(t, ctx, source, defaults+"REVOKE SELECT ON SEQUENCES FROM codename_backup;")
		t.Cleanup(func() { checkpointFixtureSQL(t, ctx, source, defaults+"GRANT SELECT ON SEQUENCES TO codename_backup;") })
		_, err := archive.CreateForOrganizationWithKeyFiles(ctx, withEvidence, installation, org, now, recipient, sign,
			func(context.Context) (backup.KeyFiles, error) {
				return backup.KeyFiles{Wrapped: []byte("{}"), Recipients: []byte("{}"), CheckpointSigning: wrapped}, nil
			})
		if !errors.Is(err, errcode.BACKUP001) {
			t.Fatalf("archive creation returned %v, want %v", err, errcode.BACKUP001)
		}
	})
	migrator := checkpointFixtureLogin(t, ctx, source, "migrator")
	reader := backupLogin

	for _, tc := range []struct {
		name     string
		manifest backup.Manifest
		root     ed25519.PublicKey
		want     error
	}{
		{"legacy", legacy, nil, errcode.BACKUP001},
		{"missing-organization", unscoped, nil, errcode.BACKUP001},
		{"before-delegation", beforeDelegation, nil, nil},
		{"valid", valid, root, nil},
		{"wrong-root", valid, public, errcode.BACKUP001},
		{"missing-root", valid, nil, errcode.BACKUP001},
		{"missing-wrap", missing, root, errcode.BACKUP001},
		{"wrong-generation", mismatched, root, errcode.BACKUP001},
		{"wrong-rows", wrongRows, root, errcode.BACKUP001},
		{"revoked-read-acl", valid, root, errcode.BACKUP001},
		{"target-database-acl", valid, root, errcode.BACKUP001},
		{"database-default-acl", valid, root, errcode.BACKUP001},
		{"missing-default-select", valid, root, errcode.BACKUP001},
		{"global-function-default-acl", withGlobalFunctionACL, root, nil},
		{"backup-role-temp", valid, root, errcode.BACKUP001},
		{"outside-schema-usage", valid, root, errcode.BACKUP001},
		{"outside-table-select", valid, root, errcode.BACKUP001},
		{"backup-login-create", valid, root, errcode.BACKUP001},
		{"unexpected-connect", valid, root, errcode.BACKUP001},
		{"unexpected-membership", valid, root, errcode.BACKUP001},
		{"archive-object-digest", valid, root, errcode.BACKUP001},
		{"key-object-unavailable", valid, root, errcode.WORK002},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := "checkpoint_" + strings.ReplaceAll(tc.name, "-", "_")
			checkpointFixtureSQL(t, ctx, source, "CREATE DATABASE "+database+" TEMPLATE template0;")
			target := *source
			target.Path = "/" + database
			checkpointFixtureSQL(t, ctx, &target, testkit.PostgresRoleSQL(t, "../../../db", database, false))
			checkpointFixtureSQL(t, ctx, &target, "GRANT CONNECT ON DATABASE "+database+" TO rehearsal_migrator,rehearsal_backup;")
			migrator.Path, reader.Path = target.Path, target.Path
			dsn, passfile := checkpointFixtureConnection(t, migrator)
			readerDSN, readerPassfile := checkpointFixtureConnection(t, reader)
			// Both connections use the operator's passfile for the isolated target.
			readerLine, err := os.ReadFile(readerPassfile)
			requireKeyTest(t, err)
			writerLine, err := os.ReadFile(passfile)
			requireKeyTest(t, err)
			requireKeyTest(t, os.WriteFile(passfile, append(writerLine, readerLine...), 0600))
			copiedKeys := false
			var restore backup.RestoreTarget = checkpointBackupTool(t, dsn, passfile)
			changes := map[string]string{
				"target-database-acl":    "GRANT TEMP ON DATABASE " + database + " TO PUBLIC",
				"missing-default-select": "ALTER DEFAULT PRIVILEGES FOR ROLE codename_migrator IN SCHEMA codename REVOKE SELECT ON TABLES FROM codename_backup",
				"database-default-acl":   "ALTER DEFAULT PRIVILEGES FOR ROLE codename_migrator GRANT INSERT ON TABLES TO codename_backup",
				"backup-role-temp":       "GRANT TEMP ON DATABASE " + database + " TO codename_backup",
				"outside-schema-usage":   "CREATE SCHEMA outside_backup; GRANT USAGE ON SCHEMA outside_backup TO codename_backup",
				"outside-table-select":   "CREATE SCHEMA outside_backup; CREATE TABLE outside_backup.sample(id int); GRANT SELECT ON outside_backup.sample TO codename_backup",
				"backup-login-create":    "GRANT CREATE ON DATABASE " + database + " TO rehearsal_backup",
				"unexpected-connect":     "CREATE ROLE stray_fixture; GRANT CONNECT ON DATABASE " + database + " TO stray_fixture",
				"unexpected-membership":  "CREATE ROLE stray_fixture LOGIN NOINHERIT; GRANT codename_api TO stray_fixture WITH INHERIT FALSE, SET TRUE",
			}
			if change := changes[tc.name]; change != "" {
				if strings.HasPrefix(change, "CREATE ROLE") {
					t.Cleanup(func() { checkpointFixtureSQL(t, ctx, &target, "DROP OWNED BY stray_fixture; DROP ROLE stray_fixture;") })
				}
				tool := restore
				restore = checkpointRestoreFunc(func(ctx context.Context, dump io.Reader) error {
					if err := tool.Restore(ctx, dump); err != nil {
						return err
					}
					checkpointFixtureSQL(t, ctx, &target, change)
					return nil
				})
			}
			if tc.name == "archive-object-digest" {
				part := objects["archives/"+tc.manifest.Digest.String()+"/0"]
				part[len(part)-1] ^= 1
				t.Cleanup(func() { part[len(part)-1] ^= 1 })
			}
			if tc.name == "key-object-unavailable" {
				failedKey := "archives/" + tc.manifest.Digest.String() + "/key-files/0"
				part := objects[failedKey]
				if len(part) == 0 {
					t.Fatal("fixture has no key object to withhold")
				}
				delete(objects, failedKey)
				t.Cleanup(func() { objects[failedKey] = part })
			}
			executor := archiveVerification{archive: archive, public: public, recovery: identity,
				restore: restore,
				rehearse: func(ctx context.Context, restore, verify func(context.Context) error) error {
					return postgres.OnEmptyBackupTarget(ctx, dsn, passfile, readerDSN, restore, verify)
				},
				checkpoint: func(ctx context.Context, installation work.ID, expected ports.BackupDatabaseEvidence) (postgres.CheckpointKeyRef, error) {
					if tc.name == "revoked-read-acl" {
						checkpointFixtureSQL(t, ctx, &target, "REVOKE SELECT ON codename.organizations FROM codename_backup;")
					}
					return postgres.VerifyRehearsedBackup(ctx, dsn, readerDSN, passfile, installation, tc.root, expected)
				},
				keys: func(context.Context, backup.KeyFiles) error {
					copiedKeys = true
					return nil
				},
			}
			result, err := executor.execute(ctx, ports.BackupArchiveRequest{Installation: installation, Organization: org,
				Artifact: tc.manifest.Digest, Manifest: tc.manifest.EncryptedDigest})
			if !errors.Is(err, tc.want) || (tc.want == nil && result.Artifact != tc.manifest.Digest) ||
				(tc.want != nil && result.Artifact != (work.Digest{})) {
				t.Fatalf("rehearsal result = %+v, %v, want %v", result, err, tc.want)
			}
			if tc.name == "outside-schema-usage" || tc.name == "outside-table-select" {
				assertBackupCLIError(t, err, errcode.BACKUP001, 1, "codename_backup에 백업 스키마 밖의 권한이 있습니다. DB 소유자 또는 DBA가 권한을 회수하세요.")
			}
			if copiedKeys != (tc.want == nil && tc.manifest.KeyFiles != nil) {
				t.Fatal("rehearsal copied storage keys without valid checkpoint evidence or omitted verified keys")
			}
			if tc.name == "key-object-unavailable" {
				assertBackupCLIError(t, err, errcode.WORK002, 8)
			}
			if tc.name == "archive-object-digest" || tc.name == "missing-organization" || tc.name == "key-object-unavailable" {
				checkpointFixtureSQL(t, ctx, &target, "REVOKE CONNECT ON DATABASE "+database+" FROM rehearsal_backup;")
				assertRestoreArchiveError(t, ctx, archive, tc.manifest, public, executor.recovery, installation, org, &target, dsn, passfile, errcode.Of(tc.want))
			}
			if tc.name == "legacy" || tc.name == "archive-object-digest" || tc.name == "missing-organization" || tc.name == "key-object-unavailable" {
				empty := checkpointFixtureSQL(t, ctx, &target, "SELECT to_regnamespace('codename') IS NULL;")
				if empty != "t" {
					t.Fatal("a rejected archive populated the target database")
				}
				return
			}
			delegationPresent := checkpointFixtureSQL(t, ctx, &target, `SELECT EXISTS (SELECT FROM codename.recovery_checkpoint_entries
				WHERE event_kind='checkpoint-key-delegated');`)
			if (delegationPresent == "t") != (tc.name != "before-delegation") {
				t.Fatal("rehearsal did not inspect the expected archive after restoring PostgreSQL")
			}
		})
	}
	t.Run("privileged-restore", func(t *testing.T) {
		goodKeys, badKeys, master := mismatchedRestoreKeys(t)
		defer clear(master)
		goodKeys.CheckpointSigning, badKeys.CheckpointSigning = wrapped, wrapped
		badArchive, err := archive.CreateForOrganizationWithKeyFiles(ctx, withEvidence, installation, org, now, recipient, sign,
			func(context.Context) (backup.KeyFiles, error) { return badKeys, nil })
		requireKeyTest(t, err)
		goodArchive, err := archive.CreateForOrganizationWithKeyFiles(ctx, withEvidence, installation, org, now, recipient, sign,
			func(context.Context) (backup.KeyFiles, error) { return goodKeys, nil })
		requireKeyTest(t, err)
		keyRecovery := create(dump, nil)
		digests := privilegedRestoreDigests{
			Valid: goodArchive.Digest, KeyRecovery: keyRecovery.Digest,
			MismatchedRecipients: badArchive.Digest, WrongCheckpoint: mismatched.Digest,
		}
		runPrivilegedRestoreFixture(t, ctx, node, source, migrator, reader, objects, identity, public, root, ref, org, digests, master)
	})
}

func assertRestoreArchiveError(t *testing.T, ctx context.Context, archive *backup.Archive, manifest backup.Manifest,
	public ed25519.PublicKey, identity secretvalue.Value, installation, org work.ID, target *url.URL, dsn, passfile string,
	want errcode.Code,
) {
	t.Helper()
	logins := checkpointRestoreLogins(map[string]string{"backup": "rehearsal_backup", "migrator": "rehearsal_migrator"})
	dir := t.TempDir()
	requireKeyTest(t, os.Chmod(dir, 0700))
	start := restoreStart{tool: "/usr/lib/postgresql/18/bin/pg_restore", scratch: dir, passfile: passfile,
		dbaPrepared: true, keyDir: dir, apiUID: 1000, workerUID: 1001}
	var startedRotation bool
	err := identity.Reveal(func(raw []byte) error {
		input := restoreArchiveInputs{artifact: manifest.Digest, public: public, dsn: dsn,
			kit: restoreKit{BackupIdentity: string(raw), MasterKeyFile: filepath.Join(dir, "master")}}
		return start.importArchive(ctx, installation, input, recoveryDatabaseFiles{admin: target.String(), logins: logins},
			&startedRotation, archive, org)
	})
	entry, _ := errcode.Lookup(want)
	assertBackupCLIError(t, err, want, entry.CLIExit)
	if startedRotation {
		t.Fatal("restore started rotating logins for a rejected archive")
	}
}

type checkpointRestoreFunc func(context.Context, io.Reader) error

func (restore checkpointRestoreFunc) Restore(ctx context.Context, dump io.Reader) error {
	return restore(ctx, dump)
}

func installCheckpointBackupFixture(t *testing.T, ctx context.Context, source *url.URL) {
	t.Helper()
	checkpointFixtureSQL(t, ctx, source, testkit.PostgresInstallSQL(t, "../../../db", source.Path[1:]))
	target := *source
	query := target.Query()
	query.Set("options", "-crole=codename_migrator")
	target.RawQuery = query.Encode()
	path := filepath.Join(t.TempDir(), "goose.env")
	requireKeyTest(t, os.WriteFile(path, []byte("GOOSE_DRIVER=postgres\nGOOSE_DBSTRING="+target.String()+"\n"), 0600))
	migrations, err := filepath.Abs("../../../db/migrations")
	requireKeyTest(t, err)
	testkit.RunPostgresFixtureCommand(t, ctx, os.Getenv("CN_TEST_GOOSE"), "",
		"-env", path, "-dir", migrations, "-table", "codename_migrations.goose_db_version", "up")
}

func checkpointFixtureSQL(t *testing.T, ctx context.Context, access *url.URL, statement string, variables ...string) string {
	t.Helper()
	dsn, passfile := checkpointFixtureConnection(t, access)
	target, err := url.Parse(dsn)
	requireKeyTest(t, err)
	query := target.Query()
	query.Set("passfile", passfile)
	target.RawQuery = query.Encode()
	args := []string{"--no-psqlrc", "--no-password", "--dbname=" + target.String(), "-qAt", "-v", "ON_ERROR_STOP=1"}
	for _, item := range variables {
		args = append(args, "-v", item)
	}
	return testkit.RunPostgresFixtureCommand(t, ctx, "/usr/lib/postgresql/18/bin/psql", statement, args...)
}

func checkpointFixtureLogin(t *testing.T, ctx context.Context, source *url.URL, role string) *url.URL {
	t.Helper()
	login, password := "rehearsal_"+role, rand.Text()
	checkpointFixtureSQL(t, ctx, source, "CREATE ROLE "+login+" LOGIN NOINHERIT PASSWORD '"+password+"';\n"+
		"GRANT codename_"+role+" TO "+login+" WITH INHERIT FALSE, SET TRUE;")
	target := *source
	target.User = url.UserPassword(login, password)
	return &target
}

func checkpointFixtureConnection(t *testing.T, access *url.URL, additional ...*url.URL) (string, string) {
	t.Helper()
	target := *access
	passfile := filepath.Join(t.TempDir(), "pgpass")
	var lines []string
	for _, db := range append([]*url.URL{access}, additional...) {
		password, _ := db.User.Password()
		lines = append(lines, strings.Join([]string{db.Hostname(), db.Port(), db.Path[1:], db.User.Username(), password}, ":"))
	}
	requireKeyTest(t, os.WriteFile(passfile, []byte(strings.Join(lines, "\n")+"\n"), 0600))
	target.User = url.User(target.User.Username())
	return target.String(), passfile
}

func checkpointBackupTool(t *testing.T, dsn, passfile string) *backup.Postgres {
	t.Helper()
	dir := t.TempDir()
	requireKeyTest(t, os.Chmod(dir, 0700))
	const bin = "/usr/lib/postgresql/18/bin/"
	tool, err := backup.NewPostgres(bin+"pg_dump", bin+"pg_restore", dir, dsn, passfile, 30*time.Second)
	requireKeyTest(t, err)
	return tool
}

func checkpointSigningFixture(t *testing.T) (ed25519.PublicKey, func([]byte) ([]byte, error)) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	requireKeyTest(t, err)
	t.Cleanup(func() { clear(private) })
	return public, func(raw []byte) ([]byte, error) { return ed25519.Sign(private, raw), nil }
}

type checkpointArchiveObjects map[string][]byte

func (objects checkpointArchiveObjects) Put(_ context.Context, key string, value []byte) error {
	objects[key] = bytes.Clone(value)
	return nil
}

func (objects checkpointArchiveObjects) Get(_ context.Context, key string) ([]byte, error) {
	value, ok := objects[key]
	if !ok {
		return nil, os.ErrNotExist
	}
	return bytes.Clone(value), nil
}

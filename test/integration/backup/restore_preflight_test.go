//go:build integration && linux

package backup_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/backup"
	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5"
	tcexec "github.com/testcontainers/testcontainers-go/exec"
)

func TestRestorePreflightStopsBeforeArchiveTool(t *testing.T) {
	ctx, dsn, node := testkit.PostgresContainer(t)
	t.Run("InitialSettingsCLI", func(t *testing.T) {
		cli := newRestoreCLI(t, ctx, node, dsn)
		checkRestoreInitialSettings(t, ctx, cli, dsn)
		t.Run("nonregular inputs", func(t *testing.T) { checkNonregularRestoreInputs(t, ctx, cli) })
	})
	admin, err := pgx.Connect(ctx, dsn)
	must(t, err)
	defer func() { _ = admin.Close(ctx) }()
	_, err = admin.Exec(ctx, testkit.PostgresRoleSQL(t, "../../../db", admin.Config().Database, false))
	must(t, err)
	db := pgx.Identifier{admin.Config().Database}.Sanitize()
	_, err = admin.Exec(ctx, "CREATE ROLE delegated LOGIN NOINHERIT PASSWORD 'fixture-only'; "+
		"GRANT CONNECT, CREATE ON DATABASE "+db+" TO delegated; "+
		"GRANT codename_migrator TO delegated WITH INHERIT FALSE, SET TRUE")
	must(t, err)
	login, err := url.Parse(dsn)
	must(t, err)
	login.User = url.UserPassword("delegated", "fixture-only")
	if err := postgres.CheckExternalRestore(ctx, login.String()); err == nil {
		t.Fatal("CREATE-only login passed permission preparation preflight")
	}

	doNotRun := func(context.Context) error {
		t.Fatal("invoked pg_restore with invalid effective ACLs")
		return nil
	}
	stop := errors.New("archive tool reached")
	reached := func(context.Context) error { return stop }
	delegateDSN, delegatePass := restoreToolConnection(t, login.String())
	plan := postgres.RestoreLoginPlan{AdminDSN: dsn, Logins: fixtureReplacementLogins(map[string]string{"migrator": "delegated"}), Evidence: &ports.BackupDatabaseEvidence{}}
	requireError(t, postgres.OnImportedBackupTarget(ctx, delegateDSN, delegatePass, doNotRun, doNotRun, plan, false),
		postgres.ErrRestorePreparation)

	_, err = admin.Exec(ctx, "GRANT codename_migrator TO delegated WITH SET FALSE")
	must(t, err)
	requireError(t, postgres.CheckPreparedExternalRestore(ctx, login.String()), postgres.ErrRestoreRole)
	requireError(t, postgres.OnImportedBackupTarget(ctx, delegateDSN, delegatePass, doNotRun, doNotRun, plan, true), postgres.ErrRestoreRole)
	_, err = admin.Exec(ctx, "GRANT codename_migrator TO delegated WITH SET TRUE")
	must(t, err)
	must(t, postgres.CheckPreparedExternalRestore(ctx, login.String()))
	_, err = admin.Exec(ctx, "CREATE ROLE second_migrator LOGIN NOINHERIT; "+
		"GRANT codename_migrator TO second_migrator WITH INHERIT FALSE, SET TRUE")
	must(t, err)
	checkLoginError(t, postgres.CheckPreparedExternalRestore(ctx, login.String()), "SET-only memberships")
	_, err = admin.Exec(ctx, "DROP ROLE second_migrator")
	must(t, err)

	// The DBA-prepared path uses the restore connection's effective grants.
	target, passfile := restoreToolConnection(t, dsn)
	_, err = admin.Exec(ctx, "ALTER DATABASE "+db+" SET default_transaction_read_only=on")
	must(t, err)
	requireError(t, postgres.OnEmptyBackupTarget(ctx, target, passfile, "", doNotRun, nil), postgres.ErrExternalPrimary)
	_, err = admin.Exec(ctx, "ALTER DATABASE "+db+" RESET default_transaction_read_only")
	must(t, err)
	for _, acl := range []struct{ apply, undo string }{
		{"GRANT TEMP ON DATABASE " + db + " TO PUBLIC", "REVOKE TEMP ON DATABASE " + db + " FROM PUBLIC"},
		{"GRANT CONNECT ON DATABASE " + db + " TO PUBLIC", "REVOKE CONNECT ON DATABASE " + db + " FROM PUBLIC"},
		{"GRANT CREATE ON SCHEMA public TO PUBLIC", "REVOKE CREATE ON SCHEMA public FROM PUBLIC"},
		{"REVOKE CREATE ON DATABASE " + db + " FROM codename_migrator", "GRANT CREATE ON DATABASE " + db + " TO codename_migrator"},
	} {
		_, err = admin.Exec(ctx, acl.apply)
		must(t, err)
		requireError(t, postgres.OnEmptyBackupTarget(ctx, target, passfile, "", doNotRun, nil), postgres.ErrRestoreACL)
		_, err = admin.Exec(ctx, acl.undo)
		must(t, err)
	}
	requireError(t, postgres.OnImportedBackupTarget(ctx, delegateDSN, delegatePass, reached, doNotRun, plan, true), stop)
}

func checkRestoreInitialSettings(t *testing.T, ctx context.Context, cli restoreCLI, dsn string) {
	t.Helper()
	cli.database(t, ctx, "/tmp/restore-initial-dsn", dsn)
	const kit = "/tmp/restore-initial-kit"
	const malformedKit = "/tmp/restore-malformed-checkpoint-kit"
	_, identity, err := backup.GenerateRecoveryKey()
	must(t, err)
	defer identity.Destroy()
	must(t, identity.Reveal(func(raw []byte) error {
		fields := map[string]string{
			"backup_identity": string(raw), "backup_verify_key": strings.Repeat("12", 32),
		}
		data, err := json.Marshal(fields)
		must(t, err)
		defer clear(data)
		cli.file(t, ctx, kit, data)
		fields["checkpoint_verify_key"] = "ab"
		malformed, err := json.Marshal(fields)
		must(t, err)
		defer clear(malformed)
		cli.file(t, ctx, malformedKit, malformed)
		return nil
	}))
	for _, tc := range []struct{ name, installationID, kitPath string }{
		{"missing installation ID", "", kit},
		{"missing database login configuration", installation.String(), kit},
		{"missing recovery kit", installation.String(), "/tmp/absent-recovery-kit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			output := cli.runForInstallation(t, ctx, tc.installationID, 1,
				"--from", strings.Repeat("ab", 32), "--recovery-kit", tc.kitPath, "--dsn-file", "/tmp/restore-initial-dsn",
				"--storage-file", "/tmp/absent-storage", "--postgres-tool", "/usr/lib/postgresql/18/bin/pg_restore",
				"--scratch", "/tmp/absent-scratch", "--db-logins-file", "/tmp/absent-db-logins")
			if string(output) != errcode.REQ006.Error()+"\n" {
				t.Fatalf("restore output = %q, want only %s", output, errcode.REQ006)
			}
		})
	}
	for _, tc := range []struct {
		name, directory, kitPath string
		code                     errcode.Code
		exit                     int
	}{
		{"missing storage file", "/var", kit, errcode.REQ006, 1},
		{"read-only credential directory", "/sys", kit, errcode.PLATFORM001, 9},
		{"malformed checkpoint key before directory write", "/sys", malformedKit, errcode.REQ006, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, err := json.Marshal(map[string]any{
				"dsn_file": "/tmp/restore-initial-dsn", "directory": tc.directory,
				"roles": map[string]any{
					"api": map[string]int{"uid": 1001}, "worker": map[string]int{"uid": 1002},
					"signer": map[string]int{"uid": 1003}, "gateway": map[string]int{"uid": 1004},
					"recovery": struct{}{}, "backup": struct{}{}, "migrator": struct{}{},
				},
			})
			must(t, err)
			configPath := "/tmp/restore-login-config-" + strings.ReplaceAll(tc.name, " ", "-")
			cli.file(t, ctx, configPath, config)
			output := cli.run(t, ctx, tc.exit,
				"--from", strings.Repeat("ab", 32), "--recovery-kit", tc.kitPath, "--dsn-file", "/tmp/restore-initial-dsn",
				"--storage-file", "/tmp/absent-storage", "--postgres-tool", "/usr/lib/postgresql/18/bin/pg_restore",
				"--scratch", "/tmp/absent-scratch", "--db-logins-file", configPath)
			if string(output) != tc.code.Error()+"\n" {
				t.Fatalf("restore output = %q, want only %s", output, tc.code)
			}
		})
	}
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"rehearsal missing local credential", []string{"backup", "verify", "--socket", "/tmp/backup", "--worker-uid", "1001",
			"--backup-credential-file", "/tmp/absent-storage", "--scratch", "/tmp", "--dsn-file", "/tmp/restore-initial-dsn",
			"--postgres-tool", "/usr/lib/postgresql/18/bin/pg_restore", "--recovery-key-file", kit, "--verification-key-file", kit,
			"--read-credential-file", "/tmp/absent-reader"}},
		{"checkpoint restore missing recovery kit", []string{"checkpoint", "key", "restore", "--from", strings.Repeat("ab", 32),
			"--recovery-kit", "/tmp/absent-recovery-kit"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			output := cli.runCommand(t, ctx, installation.String(), 1, tc.args...)
			if string(output) != errcode.REQ006.Error()+"\n" {
				t.Fatalf("output = %q, want only %s", output, errcode.REQ006)
			}
		})
	}
}

func checkNonregularRestoreInputs(t *testing.T, ctx context.Context, cli restoreCLI) {
	t.Helper()
	const fifo = "/tmp/archive-input-fifo"
	const link = "/tmp/archive-input-link"
	const kit = "/tmp/restore-initial-kit"
	const malformedKit = "/tmp/restore-malformed-checkpoint-kit"
	for _, command := range [][]string{
		{"mkfifo", "-m", "400", fifo}, {"ln", "-s", "/tmp/restore-initial-dsn", link},
	} {
		status, _, err := cli.container.Exec(ctx, command, tcexec.WithUser("0:0"))
		must(t, err)
		if status != 0 {
			t.Fatalf("%s exited %d", command[0], status)
		}
	}
	for _, path := range []string{fifo, link} {
		for _, command := range [][]string{
			{"backup", "verify", "--socket", "/tmp/backup", "--worker-uid", "1001",
				"--backup-credential-file", path, "--scratch", "/tmp", "--dsn-file", "/tmp/restore-initial-dsn",
				"--postgres-tool", "/usr/lib/postgresql/18/bin/pg_restore", "--recovery-key-file", kit,
				"--verification-key-file", kit, "--read-credential-file", "/tmp/absent-reader"},
			{"restore", "--from", strings.Repeat("ab", 32), "--recovery-kit", kit, "--dsn-file", path,
				"--storage-file", "/tmp/absent-storage", "--postgres-tool", "/usr/lib/postgresql/18/bin/pg_restore",
				"--scratch", "/tmp/absent-scratch", "--db-logins-file", "/tmp/absent-db-logins"},
		} {
			t.Run(filepath.Base(path)+"/"+command[0], func(t *testing.T) {
				output := cli.runCommand(t, ctx, installation.String(), 1, command...)
				if string(output) != errcode.REQ006.Error()+"\n" {
					t.Fatalf("output = %q, want only %s", output, errcode.REQ006)
				}
			})
		}
	}
}

//go:build integration && linux

package backup_test

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5"
)

type backupACLCase struct {
	name, change, undo string
}

func backupACLViolations(db string) []backupACLCase {
	return []backupACLCase{
		{"role needs BYPASSRLS", "ALTER ROLE codename_backup NOBYPASSRLS", "ALTER ROLE codename_backup BYPASSRLS"},
		{"role cannot log in", "ALTER ROLE codename_backup LOGIN", "ALTER ROLE codename_backup NOLOGIN"},
		{"only backup may bypass RLS", "ALTER ROLE codename_api BYPASSRLS", "ALTER ROLE codename_api NOBYPASSRLS"},
		{"backup role has no parent", "GRANT codename_api TO codename_backup", "REVOKE codename_api FROM codename_backup"},
		{"unexpected backup member", "GRANT codename_backup TO stray WITH INHERIT FALSE, SET TRUE", "REVOKE codename_backup FROM stray"},
		{"backup membership is SET only", "GRANT codename_backup TO backup_login WITH SET FALSE", "GRANT codename_backup TO backup_login WITH SET TRUE"},
		{"backup membership cannot inherit", "GRANT codename_backup TO backup_login WITH INHERIT TRUE", "GRANT codename_backup TO backup_login WITH INHERIT FALSE"},
		{"backup membership cannot administer", "GRANT codename_backup TO backup_login WITH ADMIN TRUE", "REVOKE ADMIN OPTION FOR codename_backup FROM backup_login"},
		{"backup membership is required", "REVOKE codename_backup FROM backup_login", "GRANT codename_backup TO backup_login WITH INHERIT FALSE, SET TRUE"},
		{"reader needs LOGIN", "ALTER ROLE backup_login NOLOGIN", "ALTER ROLE backup_login LOGIN"},
		{"reader cannot inherit", "ALTER ROLE backup_login INHERIT", "ALTER ROLE backup_login NOINHERIT"},
		{"reader cannot bypass RLS", "ALTER ROLE backup_login BYPASSRLS", "ALTER ROLE backup_login NOBYPASSRLS"},
		{"reader has no other parent", "GRANT codename_api TO backup_login", "REVOKE codename_api FROM backup_login"},
		{"backup role owns nothing", "CREATE SCHEMA stray_owned AUTHORIZATION codename_backup", "DROP SCHEMA stray_owned"},
		{"backup role DB CREATE", "GRANT CREATE ON DATABASE " + db + " TO codename_backup", "REVOKE CREATE ON DATABASE " + db + " FROM codename_backup"},
		{"backup reader DB TEMP", "GRANT TEMP ON DATABASE " + db + " TO backup_login", "REVOKE TEMP ON DATABASE " + db + " FROM backup_login"},
		{"all three schemas required", "DROP SCHEMA codename_queue CASCADE", ""},
		{"schema USAGE required", "REVOKE USAGE ON SCHEMA codename FROM codename_backup", ""},
		{"external schema USAGE forbidden", "CREATE SCHEMA stray_acl; GRANT USAGE ON SCHEMA stray_acl TO codename_backup", "DROP SCHEMA stray_acl"},
		{"schema CREATE forbidden", "GRANT CREATE ON SCHEMA codename TO codename_backup", ""},
		{"schema USAGE grant option forbidden", "GRANT USAGE ON SCHEMA codename TO codename_backup WITH GRANT OPTION", ""},
		{"table SELECT required", "REVOKE SELECT ON codename.sample FROM codename_backup", ""},
		{"table write forbidden", "GRANT INSERT ON codename.sample TO codename_backup", ""},
		{"table grant option forbidden", "GRANT SELECT ON codename.sample TO codename_backup WITH GRANT OPTION", ""},
		{"sequence SELECT required", "REVOKE SELECT ON SEQUENCE codename.serial FROM codename_backup", ""},
		{"sequence USAGE forbidden", "GRANT USAGE ON SEQUENCE codename.serial TO codename_backup", ""},
		{"sequence grant option forbidden", "GRANT SELECT ON SEQUENCE codename.serial TO codename_backup WITH GRANT OPTION", ""},
		{"column grant forbidden", "GRANT SELECT (id) ON codename.sample TO codename_backup", ""},
		{"external table grant forbidden", "CREATE SCHEMA stray_acl; CREATE TABLE stray_acl.sample(id int); GRANT SELECT ON stray_acl.sample TO codename_backup", "DROP SCHEMA stray_acl CASCADE"},
		{"routine EXECUTE forbidden", "GRANT EXECUTE ON FUNCTION codename.sample_fn() TO PUBLIC", ""},
		{"required default grant missing", "ALTER DEFAULT PRIVILEGES FOR ROLE codename_migrator IN SCHEMA codename REVOKE SELECT ON TABLES FROM codename_backup", ""},
		{"extra default grant forbidden", "ALTER DEFAULT PRIVILEGES FOR ROLE codename_migrator GRANT INSERT ON TABLES TO codename_backup", "ALTER DEFAULT PRIVILEGES FOR ROLE codename_migrator REVOKE INSERT ON TABLES FROM codename_backup"},
		{"PUBLIC CONNECT forbidden", "GRANT CONNECT ON DATABASE " + db + " TO PUBLIC", "REVOKE CONNECT ON DATABASE " + db + " FROM PUBLIC"},
		{"unapproved CONNECT forbidden", "GRANT CONNECT ON DATABASE " + db + " TO stray", "REVOKE CONNECT ON DATABASE " + db + " FROM stray"},
	}
}

func TestBackupACLPolicyAppliesToBothTargets(t *testing.T) {
	ctx, adminDSN := testkit.Postgres(t)
	admin, err := pgx.Connect(ctx, adminDSN)
	must(t, err)
	t.Cleanup(func() { _ = admin.Close(context.WithoutCancel(ctx)) })
	db := pgx.Identifier{admin.Config().Database}.Sanitize()
	_, err = admin.Exec(ctx, testkit.PostgresRoleSQL(t, "../../../db", admin.Config().Database, false)+
		"CREATE ROLE backup_login LOGIN NOINHERIT; CREATE ROLE stray LOGIN NOINHERIT; "+
		"GRANT codename_backup TO backup_login WITH INHERIT FALSE, SET TRUE")
	must(t, err)
	writer, passfile := restoreToolConnection(t, adminDSN)
	plan := postgres.RestoreLoginPlan{AdminDSN: adminDSN,
		Logins: fixtureReplacementLogins(map[string]string{"backup": "backup_login"}), Evidence: &ports.BackupDatabaseEvidence{}}
	oracle, err := os.ReadFile("../postgres/testdata/db-backup-acl.sql")
	must(t, err)
	setup := func() {
		t.Helper()
		_, err := admin.Exec(ctx, backupACLFixture)
		must(t, err)
	}
	reset := func(t *testing.T, undo string) {
		t.Helper()
		_, err := admin.Exec(ctx, "DROP SCHEMA IF EXISTS codename, codename_queue, codename_migrations CASCADE;"+undo)
		must(t, err)
	}
	setup()
	_, err = admin.Exec(ctx, string(oracle))
	must(t, err)
	reset(t, "")
	for _, tc := range backupACLViolations(db) {
		t.Run(tc.name, func(t *testing.T) {
			for _, mode := range []string{"rehearsal", "restore"} {
				t.Run(mode, func(t *testing.T) {
					t.Cleanup(func() { reset(t, tc.undo) })
					applied, completed := false, false
					apply := func(context.Context) error {
						applied = true
						setup()
						_, err := admin.Exec(ctx, tc.change)
						must(t, err)
						_, err = admin.Exec(ctx, string(oracle))
						if err == nil && tc.name != "PUBLIC CONNECT forbidden" && tc.name != "unapproved CONNECT forbidden" {
							t.Error("canonical SQL accepted the violation")
						}
						return nil
					}
					complete := func(context.Context) error { completed = true; return nil }
					var err error
					if mode == "rehearsal" {
						err = postgres.OnEmptyBackupTarget(ctx, writer, passfile, "", apply, complete)
					} else {
						err = postgres.OnImportedBackupTarget(ctx, writer, passfile, apply, complete, plan, true)
					}
					code := errcode.Of(err)
					entry, _ := errcode.Lookup(code)
					if !applied || completed || !errors.Is(err, errcode.BACKUP001) || entry.CLIExit != 1 || postgres.RestorePreflightAdvice(err) == "" {
						t.Fatalf("applied=%t completed=%t code=%s exit=%d advice=%q cause=%v",
							applied, completed, code, entry.CLIExit, postgres.RestorePreflightAdvice(err), errors.Unwrap(err))
					}
				})
			}
		})
	}
}

const backupACLFixture = `
	CREATE SCHEMA codename AUTHORIZATION codename_migrator;
	CREATE SCHEMA codename_queue AUTHORIZATION codename_migrator;
	CREATE SCHEMA codename_migrations AUTHORIZATION codename_migrator;
	SET ROLE codename_migrator;
	GRANT USAGE ON SCHEMA codename, codename_queue, codename_migrations TO codename_backup;
	ALTER DEFAULT PRIVILEGES IN SCHEMA codename, codename_queue, codename_migrations GRANT SELECT ON TABLES TO codename_backup;
	ALTER DEFAULT PRIVILEGES IN SCHEMA codename, codename_queue, codename_migrations GRANT SELECT ON SEQUENCES TO codename_backup;
	CREATE TABLE codename.sample(id int);
	CREATE SEQUENCE codename.serial;
	CREATE FUNCTION codename.sample_fn() RETURNS int LANGUAGE sql RETURN 1;
	REVOKE EXECUTE ON FUNCTION codename.sample_fn() FROM PUBLIC;
	RESET ROLE;
`

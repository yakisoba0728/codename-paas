//go:build integration && linux

package backup_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/backup"
	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestPostgresBackupRestore(t *testing.T) {
	ctx, dsn := testkit.Postgres(t)
	conn, err := pgx.Connect(ctx, dsn)
	must(t, err)
	t.Cleanup(func() { _ = conn.Close(t.Context()) })
	installBackupSchema(t, ctx, conn)
	installRecoveryTargetsSchema(t, ctx, conn)
	dumpDSN := testkit.BackupLogin(t, ctx, conn, dsn)
	assertBackupAccess(t, ctx, dumpDSN)
	checkBackupACL(t, ctx, conn)
	counts := tableCounts(t, ctx, conn)

	dir := privateDir(t)
	credentialCanary := []byte(rand.Text())
	must(t, os.WriteFile(filepath.Join(dir, "checkpoint-credential"), credentialCanary, 0o400))
	source := postgresTool(t, dir, dumpDSN).WithSnapshotEvidence(postgres.CaptureBackupEvidence)
	archiveObjects := memoryObjects{}
	archive, err := backup.NewArchive(archiveObjects, dir, 16*backup.ObjectSize)
	must(t, err)
	recipient, identity, err := backup.GenerateRecoveryKey()
	must(t, err)
	t.Cleanup(identity.Destroy)
	key, sign := newSigningKey(t)
	m, err := archive.Create(ctx, source, installation, now, recipient, sign)
	must(t, err)
	if m.Database == nil {
		t.Fatal("signed backup manifest is missing database evidence")
	}
	verified, err := archive.LoadManifest(ctx, m.Digest, installation, key, identity)
	must(t, err)
	if verified.Database == nil || *verified.Database != *m.Database {
		t.Fatal("database evidence changed while loading the signed manifest")
	}
	verified.Database.Rows[0] ^= 1
	requireError(t, archive.Verify(ctx, verified, installation, key, identity), backup.ErrManifest)

	_, err = conn.Exec(ctx, "UPDATE codename_queue.fixture_history SET generation = 4, accepted = 23")
	must(t, err)
	targetURL, err := url.Parse(dsn)
	must(t, err)
	targetURL.Path = "/restored"
	recovered, restoreURL := prepareExternalRestore(t, ctx, conn, targetURL)
	t.Cleanup(func() { _ = recovered.Close(t.Context()) })
	target := postgresTool(t, dir, restoreURL.String())
	ownerDSN, ownerPass := postgresToolConnection(t, dir, restoreURL.String())
	logins := fixtureReplacementLogins(map[string]string{"backup": "backup_login", "migrator": restoreURL.User.Username()})
	plan := postgres.RestoreLoginPlan{AdminDSN: targetURL.String(), Logins: logins, Evidence: m.Database}
	_, err = recovered.Exec(ctx, "GRANT CONNECT ON DATABASE restored TO backup_login")
	must(t, err)
	unexpected := func(context.Context) error {
		t.Fatal("archive import or lock ran while a previous backup login could connect")
		return nil
	}
	blocked := postgres.OnImportedBackupTarget(ctx, ownerDSN, ownerPass, unexpected, unexpected, plan, false)
	requireError(t, blocked, errcode.BACKUP001)
	checkLoginError(t, errors.Unwrap(blocked), "close existing sessions")
	_, err = recovered.Exec(ctx, "REVOKE CONNECT ON DATABASE restored FROM backup_login")
	must(t, err)
	restore := func(ctx context.Context) error {
		return archive.Restore(ctx, m, installation, key, identity, checkpointCredentialFreeRestore{target, credentialCanary})
	}
	reader, err := url.Parse(dumpDSN)
	must(t, err)
	reader.Path = targetURL.Path
	readerDSN, readerPass := postgresToolConnection(t, dir, reader.String())
	assertRestoreEvidence(t, ctx, recovered, ownerDSN, ownerPass, plan, restore, readerDSN, readerPass)
	legacy := plan
	legacy.Evidence = nil
	err = postgres.OnImportedBackupTarget(ctx, ownerDSN, ownerPass, unexpected, unexpected, legacy, false)
	requireError(t, err, errcode.BACKUP001)
	checkLoginError(t, errors.Unwrap(err), "manifest has no database evidence")
	must(t, postgres.OnImportedBackupTarget(ctx, ownerDSN, ownerPass, restore, func(ctx context.Context) error {
		if got := tableCounts(t, ctx, recovered); !maps.Equal(counts, got) {
			t.Fatalf("restored table counts differ: %v != %v", got, counts)
		}
		checkBackupACL(t, ctx, recovered)
		return postgres.RotateRestoredLogins(ctx, targetURL.String(), installation, 4, logins)
	}, plan, false))
	t.Logf("restored %d tables with identical row counts and backup ACL", len(counts))
	restorePassword, _ := restoreURL.User.Password()
	assertRetiredLogin(t, ctx, recovered, targetURL.String(), restoreURL.User.Username(), restorePassword)
	old, err := url.Parse(dumpDSN)
	must(t, err)
	password, _ := old.User.Password()
	assertRetiredLogin(t, ctx, recovered, targetURL.String(), old.User.Username(), password)
	var generation, accepted int
	must(t, recovered.QueryRow(ctx, "SELECT generation, accepted FROM codename_queue.fixture_history").Scan(&generation, &accepted))
	if generation != 2 || accepted != 10 {
		t.Fatalf("restored history = %d/%d", generation, accepted)
	}

	files, err := backup.NewLocalWatermarks(dir)
	must(t, err)
	must(t, recovery.RecordCommitted(ctx, files, "api", history(4, 23)))
	restored := history(work.Generation(generation), uint64(accepted))
	regression, err := recovery.CheckHistory(ctx, files, "api", restored, recovery.Head{})
	if !errors.Is(err, trust.ErrHistoryRegressed) {
		t.Fatalf("older restored database was not held: %v", err)
	}
	service := openReplacementRecovery(t, ctx, targetURL.String(), logins)
	var state recovery.State
	must(t, service.InRecovery(ctx, installation, func(_ context.Context, _ recovery.Tx, persisted recovery.State) error {
		state = persisted
		return nil
	}))
	if state.Cause != recovery.Restored || state.Stage != recovery.AwaitingCheckpoint {
		t.Fatalf("restored archive did not publish its initial recovery state: %+v", state)
	}
	if regression.Source != recovery.LocalWatermark || state.Floor != 4 {
		t.Fatalf("restored database did not preserve independent history floor: %v", state)
	}
	requireError(t, state.WriterState().Check(2), trust.ErrHistoryRegressed)
	objects := archiveObjects
	object := objects["archives/"+m.Digest.String()+"/0"]
	object[len(object)-1] ^= 1
	requireError(t, archive.Restore(ctx, m, installation, key, identity, target), backup.ErrIntegrity)
}

func prepareExternalRestore(t *testing.T, ctx context.Context, admin *pgx.Conn, target *url.URL) (*pgx.Conn, url.URL) {
	t.Helper()
	password := rand.Text()
	_, err := admin.Exec(ctx, "CREATE ROLE external_restore_login LOGIN NOINHERIT NOSUPERUSER PASSWORD '"+password+"'")
	must(t, err)
	_, err = admin.Exec(ctx, "CREATE DATABASE restored OWNER external_restore_login TEMPLATE template0")
	must(t, err)
	access := *target
	access.User = url.UserPassword("external_restore_login", password)
	login, err := pgx.Connect(ctx, access.String())
	must(t, err)
	defer func() { _ = login.Close(ctx) }()
	_, err = login.Exec(ctx, testkit.PostgresRoleSQL(t, "../../../db", "restored", false))
	must(t, err)
	requireError(t, postgres.CheckExternalRestore(ctx, access.String()), postgres.ErrRestoreRole)
	_, err = admin.Exec(ctx, "GRANT codename_migrator TO external_restore_login WITH INHERIT TRUE, SET FALSE")
	must(t, err)
	requireError(t, postgres.CheckExternalRestore(ctx, access.String()), postgres.ErrRestoreRole)
	_, err = admin.Exec(ctx, "GRANT codename_migrator TO external_restore_login WITH INHERIT FALSE, SET TRUE")
	must(t, err)
	must(t, postgres.CheckExternalRestore(ctx, access.String()))
	var empty, superuser bool
	must(t, login.QueryRow(ctx, `SELECT to_regnamespace('codename') IS NULL AND to_regnamespace('codename_queue') IS NULL
		AND to_regnamespace('codename_migrations') IS NULL, rolsuper FROM pg_roles WHERE rolname=current_user`).Scan(&empty, &superuser))
	if !empty || superuser {
		t.Fatal("external restore requires an empty database and an unprivileged login")
	}
	recovered, err := pgx.Connect(ctx, target.String())
	must(t, err)
	return recovered, access
}

func assertRestoreEvidence(t *testing.T, ctx context.Context, admin *pgx.Conn, dsn, passfile string,
	plan postgres.RestoreLoginPlan, restore func(context.Context) error, readerDSN, readerPass string,
) {
	t.Helper()
	noLock := func(context.Context) error {
		t.Fatal("restore published the recovery lock before verifying the database evidence")
		return nil
	}
	for _, mismatch := range []struct {
		name, detail, change, undo string
	}{
		{"ACL", "schema or object ACLs", "REVOKE SELECT ON codename.projects FROM codename_backup", ""},
		{"schema ACL", "schema or object ACLs", "GRANT USAGE ON SCHEMA codename TO PUBLIC", ""},
		{"default ACL", "schema or object ACLs",
			"ALTER DEFAULT PRIVILEGES FOR ROLE codename_migrator IN SCHEMA codename GRANT SELECT ON TABLES TO PUBLIC", ""},
		{"column ACL", "schema or object ACLs", "GRANT SELECT (id) ON codename.projects TO codename_gateway", ""},
		{"routine ACL", "schema or object ACLs", "GRANT EXECUTE ON FUNCTION codename.tenant_org() TO PUBLIC", ""},
		{"policy", "schema or object ACLs", "DROP POLICY local_scope ON codename.installations", ""},
		{"policy roles", "schema or object ACLs", "ALTER POLICY local_scope ON codename.installations TO codename_api", ""},
		{"policy predicate", "schema or object ACLs",
			"ALTER POLICY local_scope ON codename.installations USING (true) WITH CHECK (true)", ""},
		{"owner", "tenant table ownership", "ALTER TABLE codename.projects OWNER TO CURRENT_USER", ""},
		{"RLS", "tenant table ownership", "ALTER TABLE codename.projects NO FORCE ROW LEVEL SECURITY", ""},
		{"catalog digest", "schema or object ACLs", "", ""},
		{"database privileges", "PUBLIC can create temporary objects", "GRANT TEMP ON DATABASE restored TO PUBLIC", "REVOKE TEMP ON DATABASE restored FROM PUBLIC"},
		{"direct backup TEMP", "runtime role or login has CREATE or TEMP", "GRANT TEMP ON DATABASE restored TO codename_backup", "REVOKE TEMP ON DATABASE restored FROM codename_backup"},
		{"direct backup CREATE", "runtime role or login has CREATE or TEMP", "GRANT CREATE ON DATABASE restored TO backup_login", "REVOKE CREATE ON DATABASE restored FROM backup_login"},
		{"explicit CONNECT", "close existing sessions", "GRANT CONNECT ON DATABASE restored TO codename_api", "REVOKE CONNECT ON DATABASE restored FROM codename_api"},
		{"outside schema USAGE", "outside the backup schemas",
			"CREATE SCHEMA outside_backup; GRANT USAGE ON SCHEMA outside_backup TO codename_backup",
			"DROP SCHEMA outside_backup"},
		{"outside table SELECT", "outside the backup schemas",
			"CREATE SCHEMA outside_backup; CREATE TABLE outside_backup.sample(id int); GRANT SELECT ON outside_backup.sample TO codename_backup",
			"DROP SCHEMA outside_backup CASCADE"},
		{"database-wide default ACL", "unexpected backup default privileges",
			"ALTER DEFAULT PRIVILEGES FOR ROLE codename_migrator GRANT INSERT ON TABLES TO codename_backup",
			"ALTER DEFAULT PRIVILEGES FOR ROLE codename_migrator REVOKE INSERT ON TABLES FROM codename_backup"},
		{"organizations", "organization row counts", `UPDATE codename.projects
			SET org_id='00000000-0000-4000-8000-00000000000b', id='00000000-0000-4000-8000-000000000012', name='relocated-fixture'
			WHERE org_id='00000000-0000-4000-8000-00000000000a'`, ""},
	} {
		t.Run(mismatch.name, func(t *testing.T) {
			t.Cleanup(func() {
				_, err := admin.Exec(ctx, "DROP SCHEMA IF EXISTS codename, codename_queue, codename_migrations CASCADE")
				must(t, err)
				if mismatch.undo != "" {
					_, err = admin.Exec(ctx, mismatch.undo)
					must(t, err)
				}
			})
			review := plan
			if mismatch.name == "catalog digest" {
				evidence := *plan.Evidence
				evidence.Catalog[0] ^= 1
				review.Evidence = &evidence
			}
			altered := func(ctx context.Context) error {
				if err := restore(ctx); err != nil {
					return err
				}
				if mismatch.change != "" {
					if _, err := admin.Exec(ctx, mismatch.change); err != nil {
						return err
					}
				}
				if mismatch.undo == "" {
					requireRehearsalEvidenceError(t, ctx, admin, dsn, readerDSN, readerPass, review.Evidence)
				}
				return nil
			}
			err := postgres.OnImportedBackupTarget(ctx, dsn, passfile, altered, noLock, review, false)
			requireError(t, err, errcode.BACKUP001)
			checkLoginError(t, errors.Unwrap(err), mismatch.detail)
		})
	}
}

func requireRehearsalEvidenceError(t *testing.T, ctx context.Context, admin *pgx.Conn, writer, reader, passfile string,
	expected *ports.BackupDatabaseEvidence,
) {
	t.Helper()
	_, err := admin.Exec(ctx, "GRANT CONNECT ON DATABASE restored TO backup_login")
	must(t, err)
	_, verifyErr := postgres.VerifyRehearsedBackup(ctx, writer, reader, passfile, installation, nil, *expected)
	_, err = admin.Exec(ctx, "REVOKE CONNECT ON DATABASE restored FROM backup_login")
	must(t, err)
	requireError(t, verifyErr, errcode.BACKUP001)
}

type checkpointCredentialFreeRestore struct {
	target backup.RestoreTarget
	canary []byte
}

func (r checkpointCredentialFreeRestore) Restore(ctx context.Context, dump io.Reader) error {
	body, err := io.ReadAll(dump)
	if err != nil {
		return err
	}
	defer clear(body)
	if bytes.Contains(body, r.canary) {
		return errors.New("backup archive contains host checkpoint credentials")
	}
	return r.target.Restore(ctx, bytes.NewReader(body))
}

func postgresTool(t *testing.T, dir, dsn string) *backup.Postgres {
	t.Helper()
	const bin = "/usr/lib/postgresql/18/bin"
	connection, passfile := postgresToolConnection(t, dir, dsn)
	p, err := backup.NewPostgres(bin+"/pg_dump", bin+"/pg_restore", dir, connection, passfile, 30*time.Second)
	must(t, err)
	return p
}

func restoreToolConnection(t *testing.T, dsn string) (string, string) {
	t.Helper()
	return postgresToolConnection(t, privateDir(t), dsn)
}

func postgresToolConnection(t *testing.T, dir, dsn string) (string, string) {
	t.Helper()
	local, err := url.Parse(dsn)
	must(t, err)
	password, _ := local.User.Password()
	user := local.User.Username()
	local.User = url.User(user)
	passfile := filepath.Join(dir, user+".passfile")
	must(t, os.WriteFile(passfile, []byte(strings.Join([]string{local.Hostname(), local.Port(), local.Path[1:], user, password}, ":")+"\n"), 0o600))
	return local.String(), passfile
}

func installBackupSchema(t *testing.T, ctx context.Context, conn *pgx.Conn) {
	t.Helper()
	var version int
	must(t, conn.QueryRow(ctx, "SELECT current_setting('server_version_num')::int").Scan(&version))
	if version != 180007 {
		t.Fatalf("PostgreSQL version = %d, want 180007", version)
	}
	_, err := conn.Exec(ctx, testkit.PostgresRoleSQL(t, "../../../db", conn.Config().Database, true))
	must(t, err)
	migration, err := os.ReadFile("../../../db/migrations/0001_init.sql")
	must(t, err)
	up, _, ok := strings.Cut(string(migration), "-- +goose Down")
	if !ok {
		t.Fatal("migration is missing its Up/Down boundary")
	}
	_, err = conn.Exec(ctx, "BEGIN; SET LOCAL ROLE codename_migrator; "+up+"\nCOMMIT;")
	must(t, err)
	_, err = conn.Exec(ctx, `INSERT INTO codename.installations
		(id, access_profile, isolation_profile, management_origin, trust_generation)
		VALUES ($1, 'local', 'standard', 'https://admin.example.test', 2)`, installation.String())
	must(t, err)
	_, err = conn.Exec(ctx, `
		INSERT INTO codename.organizations (id, installation_id, name)
			SELECT fixture.id::uuid, i.id, fixture.name
			FROM codename.installations i CROSS JOIN (VALUES
				('00000000-0000-4000-8000-00000000000a', 'org-a'),
				('00000000-0000-4000-8000-00000000000b', 'org-b')) fixture(id,name);
		INSERT INTO codename.projects (org_id, id, name)
			SELECT id, '00000000-0000-4000-8000-000000000011', 'backup-test'
			FROM codename.organizations;
		BEGIN;
		SET LOCAL ROLE codename_migrator;
		CREATE TABLE codename_queue.fixture_history (generation int, accepted int);
		INSERT INTO codename_queue.fixture_history VALUES (2, 10);
		ALTER TABLE codename_queue.fixture_history ENABLE ROW LEVEL SECURITY;
		ALTER TABLE codename_queue.fixture_history FORCE ROW LEVEL SECURITY;
		CREATE TABLE codename_migrations.fixture_version (version int);
		INSERT INTO codename_migrations.fixture_version VALUES (1);
		COMMIT;`)
	must(t, err)
}

type restoreFixtureEffects struct{ recovery.Effects }

func assertBackupAccess(t *testing.T, ctx context.Context, dsn string) {
	t.Helper()
	session, err := pgx.Connect(ctx, dsn)
	must(t, err)
	defer func() { _ = session.Close(ctx) }()
	_, err = session.Exec(ctx, "SET ROLE codename_backup")
	must(t, err)
	var orgs, projects int
	must(t, session.QueryRow(ctx, `SELECT (SELECT count(*) FROM codename.organizations),
		(SELECT count(*) FROM codename.projects)`).Scan(&orgs, &projects))
	if orgs != 2 || projects != 2 {
		t.Fatalf("backup role saw %d organizations and %d projects", orgs, projects)
	}
	for _, statement := range []string{
		"INSERT INTO codename.organizations DEFAULT VALUES",
		"UPDATE codename.organizations SET name = name",
		"DELETE FROM codename.organizations",
		"TRUNCATE codename.projects",
		"CREATE TABLE codename.forbidden (id integer)",
		"CREATE TABLE public.forbidden (id integer)",
		"CREATE TEMP TABLE forbidden (id integer)",
		"SELECT nextval('codename.audit_events_id_seq')",
		"SET ROLE codename_migrator",
	} {
		_, err := session.Exec(ctx, statement)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Fatalf("%s: want 42501, got %v", statement, err)
		}
		t.Logf("%s rejected with 42501", statement)
	}
}

func checkBackupACL(t *testing.T, ctx context.Context, conn *pgx.Conn) {
	t.Helper()
	sql, err := os.ReadFile("../postgres/testdata/db-backup-acl.sql")
	must(t, err)
	_, err = conn.Exec(ctx, string(sql))
	must(t, err)
	var bypass []string
	must(t, conn.QueryRow(ctx, "SELECT array_agg(rolname::text ORDER BY rolname) FROM pg_roles WHERE rolbypassrls AND NOT rolsuper").Scan(&bypass))
	if !slices.Equal(bypass, []string{"codename_backup"}) {
		t.Fatalf("non-superuser BYPASSRLS roles = %v", bypass)
	}
	t.Log("codename_backup is the sole non-superuser BYPASSRLS role")
	var unprotected int
	must(t, conn.QueryRow(ctx, `SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
		WHERE n.nspname IN ('codename','codename_queue') AND c.relkind IN ('r','p')
			AND NOT (c.relrowsecurity AND c.relforcerowsecurity)`).Scan(&unprotected))
	if unprotected != 0 {
		t.Fatalf("found %d Codename tables without FORCE RLS", unprotected)
	}
}

func tableCounts(t *testing.T, ctx context.Context, conn *pgx.Conn) map[string]int64 {
	t.Helper()
	rows, err := conn.Query(ctx, `SELECT schemaname, tablename FROM pg_tables
		WHERE schemaname IN ('codename', 'codename_queue', 'codename_migrations')`)
	must(t, err)
	tables, err := pgx.CollectRows(rows, pgx.RowToStructByPos[struct{ Schema, Table string }])
	must(t, err)
	counts := make(map[string]int64, len(tables))
	for _, table := range tables {
		name := pgx.Identifier{table.Schema, table.Table}.Sanitize()
		var count int64
		must(t, conn.QueryRow(ctx, "SELECT count(*) FROM "+name).Scan(&count))
		counts[name] = count
	}
	return counts
}

func history(generation work.Generation, accepted uint64) recovery.History {
	return recovery.History{
		Installation: installation, Generation: generation,
		Organizations: map[work.ID]recovery.OrganizationFloor{{4, 5, 6}: {Accepted: accepted}},
	}
}

func privateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	must(t, os.Chmod(dir, 0o700))
	return dir
}

func requireError(t *testing.T, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("error = %v, want %v", got, want)
	}
}

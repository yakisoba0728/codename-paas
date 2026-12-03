//go:build integration && linux

package backup_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type revocationAuthority struct{ recovery.LocalAuthority }

func TestCheckpointRecoveryRevocationPermissions(t *testing.T) {
	ctx, dsn := testkit.Postgres(t)
	admin, err := pgx.Connect(ctx, dsn)
	must(t, err)
	t.Cleanup(func() { _ = admin.Close(ctx) })
	installBackupSchema(t, ctx, admin)
	checkAdditiveCheckpointPrivileges(t, ctx, admin)
	installRecoveryTargetsSchema(t, ctx, admin)
	applyRecoveryMigration(t, ctx, admin, "recovery_revocations_write_once")
	checkWriteOnceRevocationPolicies(t, ctx, admin)

	const user = "00000000-0000-4000-8000-000000000031"
	const org = "00000000-0000-4000-8000-00000000000a"
	const otherOrg = "00000000-0000-4000-8000-00000000000b"
	const project = "00000000-0000-4000-8000-000000000011"
	_, err = admin.Exec(ctx, `
		INSERT INTO codename.users (id,installation_id,account_name,password_phc,mfa_ciphertext)
			SELECT '`+user+`', id,'restored-member','$argon2id$fixture','' FROM codename.installations;
		INSERT INTO codename.memberships (org_id,user_id,role)
			SELECT id,'`+user+`','admin' FROM codename.organizations;
		INSERT INTO codename.project_grants (org_id, project_id, user_id, access)
			SELECT org_id,id,'`+user+`','read' FROM codename.projects;
	`)
	must(t, err)
	key, private, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	defer clear(private)
	_, err = admin.Exec(ctx, `INSERT INTO codename.trust_keys
		(installation_id,key_id,purpose,trust_generation,public_key,not_before,expires_at)
		VALUES ($1,'revocation-test','recovery',2,$2,$3::timestamptz - interval '1 day',$3::timestamptz + interval '1 day')`,
		installation.String(), []byte(key), now)
	must(t, err)
	login := recoveryLogin(t, ctx, admin, dsn)
	store, err := postgres.Open(ctx, login, postgres.Recovery, 2)
	must(t, err)
	t.Cleanup(store.Close)
	persist, err := postgres.NewRecoveryStore(store, func(pgx.Tx) recovery.Effects { return restoreFixtureEffects{} })
	must(t, err)
	must(t, persist.LockRestored(ctx, recovery.History{Installation: installation, Generation: 2}, 2))
	service, err := recovery.New(persist, revocationAuthority{})
	must(t, err)
	_, err = admin.Exec(ctx, "UPDATE codename.users SET disabled_at='2000-01-01 UTC' WHERE id=$1", user)
	must(t, err)
	entries := signedRevocations(t, private, "user/"+user, "org/"+org+"/member/"+user,
		"org/"+org+"/project/"+project+"/grant/"+user, "user/00000000-0000-4000-8000-000000000032")
	expect := entries[len(entries)-1].Head
	requireError(t, service.Replay(ctx, installation, expect, entries, make(ed25519.PublicKey, ed25519.PublicKeySize)), recovery.ErrCheckpoint)
	must(t, service.Replay(ctx, installation, expect, entries, key))

	var disabled, revoked, grantRevoked, otherKept, missingAudited bool
	must(t, admin.QueryRow(ctx, `SELECT
		(SELECT disabled_at = '2000-01-01 UTC' FROM codename.users WHERE id=$1),
		(SELECT revoked_at IS NOT NULL FROM codename.memberships WHERE org_id=$2 AND user_id=$1),
		(SELECT revoked_at IS NOT NULL FROM codename.project_grants WHERE org_id=$2 AND user_id=$1),
		(SELECT revoked_at IS NULL FROM codename.project_grants WHERE org_id=$3 AND user_id=$1),
		(SELECT count(*)=1 FROM codename.installation_audit WHERE action='checkpoint-revocation-subject-missing')`, user, org, otherOrg).
		Scan(&disabled, &revoked, &grantRevoked, &otherKept, &missingAudited))
	if !disabled || !revoked || !grantRevoked || !otherKept || !missingAudited {
		t.Fatal("signed post-backup denials or missing-subject audit were lost or escaped their scope")
	}
	checkRecoveryDenials(t, ctx, login, org, otherOrg)
}

func applyRecoveryMigration(t *testing.T, ctx context.Context, conn *pgx.Conn, file string) {
	t.Helper()
	up := testkit.PostgresMigrationUp(t, "../../../db/migrations", file)
	_, err := conn.Exec(ctx, "BEGIN; SET LOCAL ROLE codename_migrator; "+up+"\nCOMMIT")
	must(t, err)
}

func checkAdditiveCheckpointPrivileges(t *testing.T, ctx context.Context, conn *pgx.Conn) {
	t.Helper()
	catalog := func() [6]bool {
		var values [6]bool
		must(t, conn.QueryRow(ctx, `SELECT
			has_table_privilege('codename_worker','codename.recovery_checkpoint_entries','SELECT'),
			has_table_privilege('codename_worker','codename.recovery_checkpoint_destinations','SELECT'),
			has_column_privilege('codename_signer','codename.recovery_checkpoint_destinations','endpoint','SELECT'),
			has_column_privilege('codename_api','codename.recovery_checkpoint_destinations','installation_id','SELECT'),
			has_column_privilege('codename_api','codename.recovery_checkpoint_destinations','verified_at','SELECT'),
			has_column_privilege('codename_api','codename.recovery_checkpoint_destinations','endpoint','SELECT')`).
			Scan(&values[0], &values[1], &values[2], &values[3], &values[4], &values[5]))
		return values
	}
	fresh := catalog()
	_, err := conn.Exec(ctx, `
		REVOKE SELECT ON codename.recovery_checkpoint_entries, codename.recovery_checkpoint_destinations FROM codename_worker;
		GRANT SELECT ON codename.recovery_checkpoint_destinations TO codename_signer, codename_api;
		REVOKE SELECT (installation_id,verified_at) ON codename.recovery_checkpoint_destinations FROM codename_api`)
	must(t, err)
	if catalog() == fresh {
		t.Fatal("the old grants fixture is indistinguishable from fresh installation")
	}
	applyRecoveryMigration(t, ctx, conn, "checkpoint_replication_permissions")
	if want := [6]bool{true, true, false, true, true, false}; fresh != want || catalog() != want {
		t.Fatal("fresh and upgraded checkpoint ACL do not match")
	}
	t.Log("fresh installation and additive migration yielded the same checkpoint permissions")
}

func recoveryLogin(t *testing.T, ctx context.Context, admin *pgx.Conn, dsn string) string {
	t.Helper()
	password := rand.Text()
	_, err := admin.Exec(ctx, "CREATE ROLE restore_qatest LOGIN NOINHERIT PASSWORD '"+password+"'; "+
		"GRANT codename_recovery TO restore_qatest WITH INHERIT FALSE, SET TRUE; GRANT CONNECT ON DATABASE "+
		pgx.Identifier{admin.Config().Database}.Sanitize()+" TO restore_qatest")
	must(t, err)
	login, err := url.Parse(dsn)
	must(t, err)
	login.User = url.UserPassword("restore_qatest", password)
	return login.String()
}

func signedRevocations(t *testing.T, private ed25519.PrivateKey, paths ...string) []recovery.Checkpoint {
	t.Helper()
	var previous recovery.Head
	entries := make([]recovery.Checkpoint, 0, len(paths))
	for _, path := range paths {
		kind := recovery.RoleRemoved
		if strings.HasPrefix(path, "user/") {
			kind = recovery.AccountDisabled
		}
		next, err := recovery.SignCheckpoint(previous, installation, work.Generation(2), kind,
			recovery.SubjectRef(path), now, func(b []byte) ([]byte, error) { return ed25519.Sign(private, b), nil })
		must(t, err)
		entries = append(entries, next)
		previous = next.Head
	}
	return entries
}

func checkRecoveryDenials(t *testing.T, ctx context.Context, login, org, otherOrg string) {
	t.Helper()
	conn, err := pgx.Connect(ctx, login)
	must(t, err)
	defer func() { _ = conn.Close(ctx) }()
	for _, statement := range []string{
		"SELECT password_phc FROM codename.users",
		"SELECT mfa_ciphertext FROM codename.users", "SELECT access FROM codename.project_grants",
		"INSERT INTO codename.users DEFAULT VALUES", "DELETE FROM codename.memberships",
	} {
		tx, err := conn.Begin(ctx)
		must(t, err)
		_, err = tx.Exec(ctx, "SET LOCAL ROLE codename_recovery; SET LOCAL app.installation_id='"+installation.String()+"'; SET LOCAL app.org_id='"+org+"'")
		must(t, err)
		_, err = tx.Exec(ctx, statement)
		must(t, tx.Rollback(ctx))
		var denial *pgconn.PgError
		if err == nil || !errors.As(err, &denial) || denial.Code != "42501" {
			t.Fatalf("recovery role accepted %q: %v", statement, err)
		}
	}
	tx, err := conn.Begin(ctx)
	must(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, "SET LOCAL ROLE codename_recovery; SET LOCAL app.installation_id='"+installation.String()+"'; SET LOCAL app.org_id='"+org+"'")
	must(t, err)
	for _, statement := range []string{
		"UPDATE codename.users SET disabled_at=NULL",
		"UPDATE codename.memberships SET revoked_at=clock_timestamp() WHERE org_id=$1",
		"UPDATE codename.project_grants SET revoked_at=NULL WHERE org_id=$1",
	} {
		var args []any
		if strings.Contains(statement, "$1") {
			args = append(args, org)
		}
		result, err := tx.Exec(ctx, statement, args...)
		must(t, err)
		if result.RowsAffected() != 0 {
			t.Fatalf("revoked row changed: %s", statement)
		}
	}
	result, err := tx.Exec(ctx, "UPDATE codename.project_grants SET revoked_at=now() WHERE org_id=$1", otherOrg)
	must(t, err)
	if result.RowsAffected() != 0 {
		t.Fatal("organization scope permitted a cross-organization update")
	}
}

func checkWriteOnceRevocationPolicies(t *testing.T, ctx context.Context, admin *pgx.Conn) {
	t.Helper()
	for _, table := range []string{"users", "memberships", "project_grants", "api_tokens", "agents",
		"agent_certificates", "confirmation_tokens", "enrollments", "human_sessions", "agent_sealing_keys"} {
		column := "revoked_at"
		if table == "users" {
			column = "disabled_at"
		}
		var found bool
		must(t, admin.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_policies WHERE schemaname='codename'
			AND tablename=$1 AND permissive='RESTRICTIVE' AND cmd='UPDATE'
			AND roles=ARRAY['codename_recovery']::name[] AND qual=$2 AND with_check=$3)`,
			table, "("+column+" IS NULL)", "("+column+" IS NOT NULL)").Scan(&found))
		if !found {
			t.Errorf("missing write-once revocation policy for %s.%s", table, column)
		}
	}
}

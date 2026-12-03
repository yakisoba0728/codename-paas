//go:build integration && linux

package backup_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/url"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5"
)

func TestRecoveryDatabaseLogins(t *testing.T) {
	ctx, dsn := testkit.Postgres(t)
	admin, err := pgx.Connect(ctx, dsn)
	must(t, err)
	defer func() { _ = admin.Close(ctx) }()
	installBackupSchema(t, ctx, admin)
	installRecoveryTargetsSchema(t, ctx, admin)
	db := pgx.Identifier{admin.Config().Database}.Sanitize()
	assertLoginConnection(t, ctx, admin, dsn, "unassigned_login", false)

	roles := []string{"api", "worker", "signer", "gateway", "recovery", "backup"}
	logins := make([]postgres.LoginReplacement, 0, len(roles))
	for _, role := range roles {
		old := role + "_before_restore"
		_, err := admin.Exec(ctx, "CREATE ROLE "+old+" LOGIN NOINHERIT PASSWORD 'fixture-only'; GRANT codename_"+role+
			" TO "+old+" WITH INHERIT FALSE, SET TRUE, ADMIN FALSE; GRANT CONNECT ON DATABASE "+db+" TO "+old)
		must(t, err)
		logins = append(logins, postgres.LoginReplacement{
			Base: "codename_" + role, Previous: old, Login: role + "_after_restore", Password: rand.Text(),
		})
	}
	old := logins[0]
	address, err := url.Parse(dsn)
	must(t, err)
	address.User = url.UserPassword(old.Previous, "fixture-only")
	heldSession, err := pgx.Connect(ctx, address.String())
	must(t, err)
	defer func() { _ = heldSession.Close(ctx) }()
	_, err = heldSession.Exec(ctx, "SET ROLE "+pgx.Identifier{old.Base}.Sanitize())
	must(t, err)
	must(t, postgres.RotateRestoredLogins(ctx, dsn, installation, 2, logins))
	if err := heldSession.Ping(ctx); err == nil {
		t.Fatal("previous login retained an established SET ROLE session")
	}
	var locked bool
	must(t, admin.QueryRow(ctx, `SELECT restore_locked AND issuance_locked AND EXISTS (
		SELECT FROM codename.recovery_states WHERE stage='awaiting-checkpoint') FROM codename.installations`).Scan(&locked))
	if !locked {
		t.Fatal("new logins were published without a durable recovery lock")
	}
	afterRestore := append([]postgres.LoginReplacement(nil), logins...)
	for i, login := range afterRestore {
		assertRetiredLogin(t, ctx, admin, dsn, login.Previous, "fixture-only")
		assertLogin(t, ctx, dsn, login.Login, login.Password, true)
		logins[i] = postgres.LoginReplacement{Base: login.Base, Previous: login.Login,
			Login: roles[i] + "_after_incident", Password: rand.Text()}
	}
	must(t, postgres.RotateLockedLogins(ctx, dsn, installation, logins))
	for i, login := range logins {
		assertRetiredLogin(t, ctx, admin, dsn, login.Previous, afterRestore[i].Password)
		assertLogin(t, ctx, dsn, login.Login, login.Password, true)
	}
}

func assertLoginConnection(t *testing.T, ctx context.Context, admin *pgx.Conn, dsn, login string, allowed bool) {
	t.Helper()
	_, err := admin.Exec(ctx, "CREATE ROLE "+pgx.Identifier{login}.Sanitize()+" LOGIN NOINHERIT PASSWORD 'fixture-only'")
	must(t, err)
	assertLogin(t, ctx, dsn, login, "fixture-only", allowed)
}

func assertRetiredLogin(t *testing.T, ctx context.Context, admin *pgx.Conn, dsn, login, password string) {
	t.Helper()
	var retired bool
	must(t, admin.QueryRow(ctx, `SELECT NOT r.rolcanlogin AND NOT EXISTS (
		SELECT FROM pg_auth_members WHERE member=r.oid) FROM pg_roles r WHERE r.rolname=$1`, login).Scan(&retired))
	if !retired {
		t.Fatalf("old login %s still holds database access", login)
	}
	if password != "" {
		assertLogin(t, ctx, dsn, login, password, false)
	}
}

func assertLogin(t *testing.T, ctx context.Context, dsn, login, password string, allowed bool) {
	t.Helper()
	address, err := url.Parse(dsn)
	must(t, err)
	address.User = url.UserPassword(login, password)
	conn, err := pgx.Connect(ctx, address.String())
	if conn != nil {
		_ = conn.Close(ctx)
	}
	if (err == nil) != allowed {
		t.Fatalf("unexpected connection result for %s (expected access=%t)", login, allowed)
	}
}

func prepareEmergencyDatabaseLogins(t *testing.T, ctx context.Context, cli restoreCLI, dsn string) {
	t.Helper()
	cli.database(t, ctx, "/tmp/dba-dsn", dsn)
	cli.file(t, ctx, "/tmp/database-logins", []byte(`{
		"dsn_file":"/tmp/dba-dsn", "directory":"/tmp/retaken",
		"roles":{"api":{"uid":65531,"previous_login":"fixture_codename_api"},
			"worker":{"uid":65532},"signer":{"uid":65533},"gateway":{"uid":65534},
			"recovery":{"previous_login":"fixture_codename_recovery"},"backup":{}}
	}`))
	code, _, err := cli.container.Exec(ctx, []string{"mkdir", "-m", "0711", "/tmp/retaken"})
	must(t, err)
	if code != 0 {
		t.Fatal("could not create fixture credential directory")
	}
}

func reopenEmergencyDatabaseLogins(t *testing.T, ctx context.Context, cli restoreCLI, output []byte, dsn string, owner *recoveryAdministrator) {
	t.Helper()
	var result struct {
		Directory string `json:"databaseCredentials"`
	}
	must(t, json.Unmarshal(output, &result))
	recoveryDSN := emergencyDatabaseFile(t, ctx, cli, result.Directory+"/recovery.dsn")
	cli.file(t, ctx, "/tmp/recovery-dsn", recoveryDSN)
	clear(recoveryDSN)
	apiDSN := emergencyDatabaseFile(t, ctx, cli, result.Directory+"/api.dsn")
	defer clear(apiDSN)
	address, err := url.Parse(strings.TrimSpace(string(apiDSN)))
	must(t, err)
	remote, err := url.Parse(dsn)
	must(t, err)
	address.Host = remote.Host
	api := openTargetStore(t, ctx, address.String(), postgres.API)
	key := secretvalue.New(owner.key[:])
	defer key.Destroy()
	owner.backend, err = postgres.NewIdentityStore(api, installation, key)
	must(t, err)
	owner.auth, err = identity.New(owner.backend, owner.clock, id.Random{}, installation, key)
	must(t, err)
}

func emergencyDatabaseFile(t *testing.T, ctx context.Context, cli restoreCLI, path string) []byte {
	t.Helper()
	reader, err := cli.container.CopyFileFromContainer(ctx, path)
	must(t, err)
	defer func() { _ = reader.Close() }()
	body, err := io.ReadAll(reader)
	must(t, err)
	return body
}

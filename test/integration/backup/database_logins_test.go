//go:build integration && linux

package backup_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/domain/recovery"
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

	logins := databaseLoginFixtures(t, ctx, admin, db, true)
	old := logins[0]
	address, err := url.Parse(dsn)
	must(t, err)
	address.User = url.UserPassword(old.Previous, "fixture-only")
	heldSession, err := pgx.Connect(ctx, address.String())
	must(t, err)
	defer func() { _ = heldSession.Close(ctx) }()
	_, err = heldSession.Exec(ctx, "SET ROLE "+pgx.Identifier{old.Base}.Sanitize())
	must(t, err)
	rotateWhileDatabaseLockIsHeld(t, ctx, dsn, admin, heldSession, logins)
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
			Login: strings.TrimPrefix(login.Base, "codename_") + "_after_incident", Password: rand.Text()}
	}
	assertDatabaseLoginRotationTimeout(t, ctx, dsn, admin, logins)
	must(t, postgres.RotateLockedLogins(ctx, dsn, installation, logins))
	for i, login := range logins {
		assertRetiredLogin(t, ctx, admin, dsn, login.Previous, afterRestore[i].Password)
		assertLogin(t, ctx, dsn, login.Login, login.Password, true)
	}
}

const rotationLockKey = "hashtextextended('codename.database-logins', 0)"

func assertDatabaseLoginRotationTimeout(t *testing.T, ctx context.Context, dsn string, admin *pgx.Conn, logins []postgres.LoginReplacement) {
	t.Helper()
	var held bool
	must(t, admin.QueryRow(ctx, "SELECT pg_try_advisory_lock("+rotationLockKey+")").Scan(&held))
	if !held {
		t.Fatal("could not hold the rotation coordination lock")
	}
	defer func() { _, _ = admin.Exec(ctx, "SELECT pg_advisory_unlock("+rotationLockKey+")") }()
	deadline, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	err := postgres.RotateLockedLogins(deadline, dsn, installation, logins)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("rotation deadline error: %v", err)
	}
	checkLoginError(t, err, "database login rotation lock")
	for _, login := range logins {
		var disabled bool
		must(t, admin.QueryRow(ctx, "SELECT NOT rolcanlogin FROM pg_roles WHERE rolname=$1", login.Previous).Scan(&disabled))
		if !disabled {
			t.Fatalf("rotation deadline left the previous login %q enabled", login.Previous)
		}
	}
}

func rotateWhileDatabaseLockIsHeld(t *testing.T, ctx context.Context, dsn string, admin, prior *pgx.Conn, logins []postgres.LoginReplacement) {
	t.Helper()
	var held bool
	must(t, admin.QueryRow(ctx, "SELECT pg_try_advisory_lock("+rotationLockKey+")").Scan(&held))
	if !held {
		t.Fatal("could not hold the rotation coordination lock")
	}
	defer func() { _, _ = admin.Exec(ctx, "SELECT pg_advisory_unlock("+rotationLockKey+")") }()
	rotated := make(chan error, 1)
	go func() { rotated <- postgres.RotateRestoredLogins(ctx, dsn, installation, 2, logins) }()
	deadline, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for prior.Ping(deadline) == nil {
		select {
		case err := <-rotated:
			t.Fatalf("rotation exited while coordination lock was held: %v", err)
		case <-deadline.Done():
			t.Fatal("previous session remained connected while rotation waited for coordination")
		case <-ticker.C:
		}
	}
	if deadline.Err() != nil {
		t.Fatal("previous session remained connected while rotation waited for coordination")
	}
	must(t, admin.QueryRow(ctx, "SELECT pg_advisory_unlock("+rotationLockKey+")").Scan(&held))
	if !held {
		t.Fatal("could not release the rotation coordination lock")
	}
	must(t, <-rotated)
}

func databaseLoginFixtures(t *testing.T, ctx context.Context, admin *pgx.Conn, db string, connect bool) []postgres.LoginReplacement {
	t.Helper()
	roles := []string{"api", "worker", "signer", "gateway", "recovery", "backup", "migrator"}
	logins := make([]postgres.LoginReplacement, 0, len(roles))
	for _, role := range roles {
		old := role + "_before_restore"
		create := "CREATE ROLE " + old + " LOGIN NOINHERIT PASSWORD 'fixture-only'; GRANT codename_" + role +
			" TO " + old + " WITH INHERIT FALSE, SET TRUE, ADMIN FALSE"
		if connect {
			create += "; GRANT CONNECT ON DATABASE " + db + " TO " + old
		}
		_, err := admin.Exec(ctx, create)
		must(t, err)
		logins = append(logins, postgres.LoginReplacement{
			Base: "codename_" + role, Previous: old, Login: role + "_after_restore", Password: rand.Text(),
		})
	}
	return logins
}

func TestRecoveryLoginRejectionPreservesDatabase(t *testing.T) {
	ctx, dsn := testkit.Postgres(t)
	admin, err := pgx.Connect(ctx, dsn)
	must(t, err)
	defer func() { _ = admin.Close(ctx) }()
	installBackupSchema(t, ctx, admin)
	installRecoveryTargetsSchema(t, ctx, admin)
	db := pgx.Identifier{admin.Config().Database}.Sanitize()
	_, err = admin.Exec(ctx, "UPDATE codename.installations SET issuance_locked=false")
	must(t, err)
	logins := databaseLoginFixtures(t, ctx, admin, db, false)
	must(t, postgres.CheckRestoreLoginIsolation(ctx, dsn, logins))

	expected := make(map[string]string, len(logins))
	for _, login := range logins {
		expected[login.Base] = login.Previous
	}
	must(t, postgres.CheckExternalInstallationLogins(ctx, dsn, expected))
	_, err = admin.Exec(ctx, "CREATE ROLE additional_migrator LOGIN NOINHERIT; "+
		"GRANT codename_migrator TO additional_migrator WITH INHERIT FALSE, SET TRUE, ADMIN FALSE")
	must(t, err)
	checkLoginError(t, postgres.CheckExternalInstallationLogins(ctx, dsn, expected), "SET-only memberships")
	checkLoginError(t, postgres.RotateRestoredLogins(ctx, dsn, installation, 2, logins), "SET-only memberships")
	_, err = admin.Exec(ctx, "DROP ROLE additional_migrator")
	must(t, err)
	assertRotationRolledBack(t, ctx, admin, logins)
	requireError(t, postgres.RotateLockedLogins(ctx, dsn, installation, logins), recovery.ErrRestore)
	assertRotationRolledBack(t, ctx, admin, logins)

	// An already connected login remains exposed even after its CONNECT is revoked.
	_, err = admin.Exec(ctx, "GRANT CONNECT ON DATABASE "+db+" TO api_before_restore")
	must(t, err)
	checkLoginError(t, postgres.CheckRestoreLoginIsolation(ctx, dsn, logins), "close existing sessions")
	roleDSN, err := url.Parse(dsn)
	must(t, err)
	roleDSN.User = url.UserPassword("api_before_restore", "fixture-only")
	checkLoginError(t, postgres.CheckRestoreLoginIsolation(ctx, roleDSN.String(), logins), "superuser")
	checkLoginError(t, postgres.RotateRestoredLogins(ctx, roleDSN.String(), installation, 2, logins), "superuser")
	peer, err := pgx.Connect(ctx, roleDSN.String())
	must(t, err)
	defer func() { _ = peer.Close(ctx) }()
	_, err = admin.Exec(ctx, "REVOKE CONNECT ON DATABASE "+db+" FROM api_before_restore")
	must(t, err)
	checkLoginError(t, postgres.CheckRestoreLoginIsolation(ctx, dsn, logins), "close existing sessions")
	must(t, peer.Close(ctx))

	_, err = admin.Exec(ctx, "GRANT codename_api TO api_before_restore WITH INHERIT TRUE")
	must(t, err)
	checkLoginError(t, postgres.CheckExternalInstallationLogins(ctx, dsn, expected), "SET-only memberships")
	_, err = admin.Exec(ctx, "GRANT codename_api TO api_before_restore WITH INHERIT FALSE, ADMIN TRUE")
	must(t, err)
	checkLoginError(t, postgres.CheckExternalInstallationLogins(ctx, dsn, expected), "SET-only memberships")
	_, err = admin.Exec(ctx, "GRANT codename_api TO api_before_restore WITH ADMIN FALSE")
	must(t, err)
	must(t, postgres.CheckExternalInstallationLogins(ctx, dsn, expected))
	expected["codename_api"] = "unexpected_login"
	checkLoginError(t, postgres.CheckExternalInstallationLogins(ctx, dsn, expected), "SET-only memberships")
	_, err = admin.Exec(ctx, "GRANT CONNECT ON DATABASE "+db+" TO PUBLIC")
	must(t, err)
	requireError(t, postgres.CheckExternalInstallationLogins(ctx, dsn, expected), postgres.ErrRestoreACL)
	_, err = admin.Exec(ctx, "REVOKE CONNECT ON DATABASE "+db+" FROM PUBLIC")
	must(t, err)

	// A conflict halfway through role creation must roll back the earlier replacements and lock.
	conflict := pgx.Identifier{logins[1].Login}.Sanitize()
	_, err = admin.Exec(ctx, "CREATE ROLE "+conflict)
	must(t, err)
	checkLoginError(t, postgres.RotateRestoredLogins(ctx, dsn, installation, 2, logins), "replacement login already exists")
	_, err = admin.Exec(ctx, "DROP ROLE "+conflict)
	must(t, err)
	assertRotationRolledBack(t, ctx, admin, logins)

	_, err = admin.Exec(ctx, "CREATE ROLE unrelated LOGIN; GRANT CONNECT ON DATABASE "+db+" TO unrelated")
	must(t, err)
	checkLoginError(t, postgres.RotateRestoredLogins(ctx, dsn, installation, 2, logins), "revoke current CP login CONNECT")
	assertRotationRolledBack(t, ctx, admin, logins)
	_, err = admin.Exec(ctx, "REVOKE CONNECT ON DATABASE "+db+" FROM unrelated")
	must(t, err)
	must(t, postgres.CheckRestoreLoginIsolation(ctx, dsn, logins))
}

func assertRotationRolledBack(t *testing.T, ctx context.Context, admin *pgx.Conn, logins []postgres.LoginReplacement) {
	t.Helper()
	var locked bool
	must(t, admin.QueryRow(ctx, "SELECT restore_locked OR issuance_locked FROM codename.installations").Scan(&locked))
	if locked {
		t.Fatal("rejected rotation committed the installation lock")
	}
	for _, login := range logins {
		var intact bool
		must(t, admin.QueryRow(ctx, `SELECT to_regrole($3) IS NULL AND r.rolcanlogin
			AND pg_has_role(r.oid,$2::name,'SET') FROM pg_roles r WHERE r.rolname=$1`,
			login.Previous, login.Base, login.Login).Scan(&intact))
		if !intact {
			t.Errorf("rejected rotation modified %s or %s", login.Previous, login.Login)
		}
	}
}

func checkLoginError(t *testing.T, err error, message string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), message) {
		t.Fatalf("expected %q, got %v", message, err)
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
			"recovery":{"previous_login":"fixture_codename_recovery"},"backup":{},"migrator":{}}
	}`))
	code, _, err := cli.container.Exec(ctx, []string{"mkdir", "-m", "0711", "/tmp/retaken"})
	must(t, err)
	if code != 0 {
		t.Fatal("could not create fixture credential directory")
	}
}

func reopenEmergencyDatabaseLogins(t *testing.T, ctx context.Context, cli restoreCLI, output []byte, dsn string, owner *recoveryAdministrator) *postgres.Store {
	t.Helper()
	var result struct {
		Directory string `json:"databaseCredentials"`
	}
	must(t, json.Unmarshal(output, &result))
	recoveryDSN := emergencyDatabaseFile(t, ctx, cli, result.Directory+"/recovery.dsn")
	cli.file(t, ctx, "/tmp/recovery-dsn", recoveryDSN)
	recoveryAddress, err := url.Parse(strings.TrimSpace(string(recoveryDSN)))
	clear(recoveryDSN)
	must(t, err)
	apiDSN := emergencyDatabaseFile(t, ctx, cli, result.Directory+"/api.dsn")
	defer clear(apiDSN)
	address, err := url.Parse(strings.TrimSpace(string(apiDSN)))
	must(t, err)
	remote, err := url.Parse(dsn)
	must(t, err)
	address.Host = remote.Host
	recoveryAddress.Host = remote.Host
	api := openTargetStore(t, ctx, address.String(), postgres.API)
	key := secretvalue.New(owner.key[:])
	defer key.Destroy()
	owner.backend, err = postgres.NewIdentityStore(api, installation, key)
	must(t, err)
	owner.auth, err = identity.New(owner.backend, owner.clock, id.Random{}, installation, key)
	must(t, err)
	return openTargetStore(t, ctx, recoveryAddress.String(), postgres.Recovery)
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

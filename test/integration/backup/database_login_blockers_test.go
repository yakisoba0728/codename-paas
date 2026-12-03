//go:build integration && linux

package backup_test

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5"
)

// A leaked login must not keep itself alive by blocking the rotation that retires it.
func TestLoginRotationEndsBlockingPreviousSessions(t *testing.T) {
	const heldPassword = "held-by-the-previous-login"
	trustLockKey := "hashtextextended('codename.trust:" + installation.String() + "', 0)"
	for _, blocker := range []struct {
		name, role, hold string
		incident         bool
	}{
		{name: "own role row", role: "api", hold: "BEGIN; ALTER ROLE CURRENT_USER PASSWORD '" + heldPassword + "'"},
		{name: "installation table", role: "migrator",
			hold: "SET ROLE codename_migrator; BEGIN; LOCK TABLE codename.installations IN ACCESS EXCLUSIVE MODE"},
		{name: "rotation coordination", role: "worker", hold: "SELECT pg_advisory_lock(" + rotationLockKey + ")"},
		{name: "installation trust", role: "signer", hold: "SELECT pg_advisory_lock(" + trustLockKey + ")"},
		{name: "own role row during an incident", role: "api", incident: true,
			hold: "BEGIN; ALTER ROLE CURRENT_USER PASSWORD '" + heldPassword + "'"},
	} {
		t.Run(blocker.name, func(t *testing.T) {
			ctx, dsn := testkit.Postgres(t)
			admin, err := pgx.Connect(ctx, dsn)
			must(t, err)
			defer func() { _ = admin.Close(ctx) }()
			installBackupSchema(t, ctx, admin)
			installRecoveryTargetsSchema(t, ctx, admin)
			logins := databaseLoginFixtures(t, ctx, admin, pgx.Identifier{admin.Config().Database}.Sanitize(), true)
			passwords := make(map[string]string, len(logins))
			for _, login := range logins {
				passwords[login.Previous] = "fixture-only"
			}
			rotate := func() error { return postgres.RotateRestoredLogins(ctx, dsn, installation, 2, logins) }
			if blocker.incident {
				must(t, rotate())
				for i, login := range logins {
					passwords[login.Login] = login.Password
					logins[i] = postgres.LoginReplacement{Base: login.Base, Previous: login.Login,
						Login: strings.TrimPrefix(login.Base, "codename_") + "_after_incident", Password: rand.Text()}
				}
				rotate = func() error { return postgres.RotateLockedLogins(ctx, dsn, installation, logins) }
			}
			var leaked postgres.LoginReplacement
			for _, login := range logins {
				if login.Base == "codename_"+blocker.role {
					leaked = login
				}
			}
			address, err := url.Parse(dsn)
			must(t, err)
			address.User = url.UserPassword(leaked.Previous, passwords[leaked.Previous])
			held, err := pgx.Connect(ctx, address.String())
			must(t, err)
			defer func() { _ = held.Close(ctx) }()
			_, err = held.Exec(ctx, blocker.hold)
			must(t, err)

			must(t, rotate())
			if held.Ping(ctx) == nil {
				t.Fatal("the previous login kept the session that blocked its rotation")
			}
			assertLogin(t, ctx, dsn, leaked.Previous, heldPassword, false)
			for _, login := range logins {
				assertRetiredLogin(t, ctx, admin, dsn, login.Previous, passwords[login.Previous])
				assertLogin(t, ctx, dsn, login.Login, login.Password, true)
			}
		})
	}
}

// Only the retiring logins lose their sessions. Another session's lock fails the rotation, which names it,
// and a role change that such a session commits while the rotation waits does not fail it.
func TestLoginRotationWaitsForOtherSessions(t *testing.T) {
	ctx, dsn := testkit.Postgres(t)
	admin, err := pgx.Connect(ctx, dsn)
	must(t, err)
	defer func() { _ = admin.Close(ctx) }()
	installBackupSchema(t, ctx, admin)
	installRecoveryTargetsSchema(t, ctx, admin)
	_, err = admin.Exec(ctx, "UPDATE codename.installations SET issuance_locked=false")
	must(t, err)
	logins := databaseLoginFixtures(t, ctx, admin, pgx.Identifier{admin.Config().Database}.Sanitize(), true)
	other, err := pgx.Connect(ctx, dsn)
	must(t, err)
	defer func() { _ = other.Close(ctx) }()
	_, err = other.Exec(ctx, "BEGIN; LOCK TABLE codename.installations IN ACCESS EXCLUSIVE MODE")
	must(t, err)

	deadline, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	err = postgres.RotateRestoredLogins(deadline, dsn, installation, 2, logins)
	checkLoginError(t, err, fmt.Sprintf("blocked by session %d of login %q", other.PgConn().PID(), "postgres"))
	_, err = other.Exec(ctx, "ROLLBACK")
	must(t, err)
	assertRotationRolledBack(t, ctx, admin, logins)

	const changed = "changed-while-the-rotation-waited"
	_, err = other.Exec(ctx, "BEGIN; ALTER ROLE "+logins[0].Previous+" PASSWORD '"+changed+"'")
	must(t, err)
	rotated := make(chan error, 1)
	go func() { rotated <- postgres.RotateRestoredLogins(ctx, dsn, installation, 2, logins) }()
	for waiting := false; !waiting; time.Sleep(20 * time.Millisecond) {
		must(t, admin.QueryRow(ctx, "SELECT EXISTS (SELECT FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))",
			int64(other.PgConn().PID())).Scan(&waiting))
	}
	_, err = other.Exec(ctx, "COMMIT")
	must(t, err)
	must(t, <-rotated)
	for _, login := range logins {
		assertRetiredLogin(t, ctx, admin, dsn, login.Previous, "fixture-only")
		assertLogin(t, ctx, dsn, login.Login, login.Password, true)
	}
	assertLogin(t, ctx, dsn, logins[0].Previous, changed, false)
}

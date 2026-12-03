//go:build integration && linux

package backup_test

import (
	"context"
	"errors"
	"net/url"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5"
)

func TestRestorePreflightStopsBeforeArchiveTool(t *testing.T) {
	ctx, dsn := testkit.Postgres(t)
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
	// The actual command uses passwordless arguments and a protected libpq passfile.
	target, passfile := restoreToolConnection(t, dsn)
	_, err = admin.Exec(ctx, "GRANT TEMP ON DATABASE "+db+" TO PUBLIC")
	must(t, err)
	if err := postgres.OnEmptyBackupTarget(ctx, target, passfile, doNotRun); err == nil {
		t.Fatal("PUBLIC TEMP was accepted")
	}
	_, err = admin.Exec(ctx, "REVOKE TEMP ON DATABASE "+db+" FROM PUBLIC")
	must(t, err)
	requireError(t, postgres.OnEmptyBackupTarget(ctx, target, passfile, reached), stop)
}

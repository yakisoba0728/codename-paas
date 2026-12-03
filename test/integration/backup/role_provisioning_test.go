//go:build integration && linux

package backup_test

import (
	"errors"
	"os"
	"testing"

	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestRoleProvisioningRejectsNestedBaseRole(t *testing.T) {
	ctx, dsn := testkit.Postgres(t)
	admin, err := pgx.Connect(ctx, dsn)
	must(t, err)
	defer func() { _ = admin.Close(ctx) }()
	roles, err := os.ReadFile("../../../db/roles.sql")
	must(t, err)
	_, err = admin.Exec(ctx, string(roles))
	must(t, err)

	_, err = admin.Exec(ctx, "CREATE ROLE fixture_group NOLOGIN; GRANT fixture_group TO codename_worker")
	must(t, err)
	_, err = admin.Exec(ctx, string(roles))
	var denial *pgconn.PgError
	if !errors.As(err, &denial) || denial.Code != "P0001" || denial.Message != "invalid Codename database role: codename_worker" {
		t.Fatalf("nested worker role was not rejected by provisioning: %v", err)
	}

	_, err = admin.Exec(ctx, "REVOKE fixture_group FROM codename_worker; CREATE ROLE fixture_worker LOGIN NOINHERIT; "+
		"GRANT codename_worker TO fixture_worker WITH INHERIT FALSE, SET TRUE, ADMIN FALSE")
	must(t, err)
	_, err = admin.Exec(ctx, string(roles))
	must(t, err)
	var canSet bool
	must(t, admin.QueryRow(ctx, "SELECT pg_has_role('fixture_worker','codename_worker','SET')").Scan(&canSet))
	if !canSet {
		t.Fatal("provisioning removed the dedicated worker login's SET membership")
	}
}

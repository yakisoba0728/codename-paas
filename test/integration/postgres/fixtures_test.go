//go:build integration

package postgres_test

import (
	"context"
	"regexp"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// The migrated fixtures verify the shipped migration chain's catalog during integration.
func runBoundaries(t *testing.T, ctx context.Context, admin *pgx.Conn, dsns map[string]string) {
	t.Helper()
	runSQLFixture(t, ctx, admin, dsns, "seed.sql")
	runSQLFixture(t, ctx, admin, dsns, "migrated/db-boundaries.sql")
	t.Log("D-059 actual role logins passed")
}

func runLifecycle(t *testing.T, ctx context.Context, admin *pgx.Conn, dsns map[string]string) {
	t.Helper()
	for _, file := range []string{"seed2.sql", "seed3.sql", "seed4.sql", "migrated/db-lifecycle.sql"} {
		runSQLFixture(t, ctx, admin, dsns, file)
	}
	t.Log("Lifecycle assertions passed with actual role logins")
}

func runSQLFixture(t *testing.T, ctx context.Context, admin *pgx.Conn, dsns map[string]string, file string) {
	t.Helper()
	groups := strings.Split(fixtureSQL(t, file), "\n\\connect - ")
	execute(t, ctx, admin, groups[0])
	for _, group := range groups[1:] {
		login, statements, _ := strings.Cut(group, "\n")
		if login == "postgres" {
			execute(t, ctx, admin, statements)
			continue
		}
		role, ok := strings.CutSuffix(login, "_login")
		dsn := dsns[role]
		if !ok || dsn == "" || role == "migrator" {
			t.Fatalf("%s: invalid fixture login %q", file, login)
		}
		session := connect(t, ctx, dsn)
		execute(t, ctx, session, statements)
		require(t, session.Close(ctx))
	}
}

var (
	fixtureUUID   = regexp.MustCompile(`^'{1,3}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})'{1,3}$`)
	fixtureDigest = regexp.MustCompile(`^'''\\\\x([0-9a-f]{64})'''$`)
	fixtureVar    = regexp.MustCompile(`:'[A-Z]+'|:(?:[A-Z]+|[de]32)\b`)
)

// The source fixtures also run in psql. Expand their UUID and digest variables
// here so the role tests can use pgx without a host-side psql dependency.
func fixtureSQL(t *testing.T, file string) string {
	t.Helper()
	var sql strings.Builder
	vars := make(map[string]string)
	for line := range strings.SplitSeq(read(t, "testdata/"+file), "\n") {
		nameAndValue, ok := strings.CutPrefix(line, `\set `)
		if !ok {
			sql.WriteString(line)
			sql.WriteByte('\n')
			continue
		}
		name, value, _ := strings.Cut(nameAndValue, " ")
		switch {
		case fixtureUUID.MatchString(value):
			vars[name] = fixtureUUID.ReplaceAllString(value, "'$1'")
		case fixtureDigest.MatchString(value):
			vars[name] = fixtureDigest.ReplaceAllString(value, "decode('$1', 'hex')")
		default:
			t.Fatalf("%s: invalid fixture variable %q", file, name)
		}
	}
	return fixtureVar.ReplaceAllStringFunc(sql.String(), func(token string) string {
		name := strings.Trim(token[1:], "'")
		value, ok := vars[name]
		if !ok {
			t.Fatalf("%s: undeclared fixture variable %q", file, name)
		}
		return value
	})
}

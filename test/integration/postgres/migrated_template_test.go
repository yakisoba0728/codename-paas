//go:build integration

package postgres_test

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5"
)

var migratedTemplate struct {
	sync.Mutex
	dsns map[string]string
}

func migrateFixture(t *testing.T, ctx context.Context, dsn string) {
	t.Helper()
	dir, err := filepath.Abs("../../../db/migrations")
	require(t, err)
	require(t, runCommand(t, ctx, os.Getenv("CN_TEST_GOOSE"), "-env", migrationEnv(t, dsn, "codename_migrator"),
		"-dir", dir, "-table", "codename_migrations.goose_db_version", "-timeout", "30s", "up"))
}

// migratedFixture clones only the tests that use the installed schema without changing cluster roles.
func migratedFixture(t *testing.T) (context.Context, *pgx.Conn, map[string]string) {
	t.Helper()
	template := os.Getenv("CN_TEST_PG_TEMPLATE_DSN")
	if template == "" {
		ctx, dsn := testkit.Postgres(t)
		admin := connect(t, ctx, dsn)
		dsns := provision(t, ctx, admin, dsn)
		migrateFixture(t, ctx, dsns["migrator"])
		return ctx, admin, dsns
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	t.Cleanup(cancel)
	rolesDSNs := prepareMigratedTemplate(t, ctx, template)
	base, err := url.Parse(template)
	require(t, err)
	source := pgx.Identifier{strings.TrimPrefix(base.Path, "/")}.Sanitize()
	name := "cn_" + strings.ToLower(rand.Text())
	database := pgx.Identifier{name}.Sanitize()
	base.Path = "/postgres"
	maintenance := connect(t, ctx, base.String())
	execute(t, ctx, maintenance, "CREATE DATABASE "+database+" TEMPLATE "+source)
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		if _, err := maintenance.Exec(cleanup, "DROP DATABASE "+database); err != nil {
			t.Errorf("drop isolated PostgreSQL fixture: %v", err)
		}
	})
	execute(t, ctx, maintenance, "REVOKE CONNECT, TEMP ON DATABASE "+database+" FROM PUBLIC; GRANT CREATE ON DATABASE "+database+" TO codename_migrator")

	dsns := make(map[string]string, len(rolesDSNs))
	for role, templateDSN := range rolesDSNs {
		parsed, err := url.Parse(templateDSN)
		require(t, err)
		login := pgx.Identifier{parsed.User.Username()}.Sanitize()
		execute(t, ctx, maintenance, fmt.Sprintf("GRANT CONNECT ON DATABASE %s TO %s; ALTER ROLE %s IN DATABASE %s SET search_path TO pg_catalog,codename",
			database, login, login, database))
		parsed.Path = "/" + name
		dsns[role] = parsed.String()
	}
	base.Path = "/" + name
	return ctx, connect(t, ctx, base.String()), dsns
}

func prepareMigratedTemplate(t *testing.T, ctx context.Context, template string) map[string]string {
	t.Helper()
	migratedTemplate.Lock()
	defer migratedTemplate.Unlock()
	if migratedTemplate.dsns == nil {
		admin, err := pgx.Connect(ctx, template)
		if err != nil {
			t.Fatal("could not connect to the PostgreSQL fixture template")
		}
		defer func() {
			closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			require(t, admin.Close(closeCtx))
		}()
		dsns := provision(t, ctx, admin, template)
		migrateFixture(t, ctx, dsns["migrator"])
		migratedTemplate.dsns = dsns
	}
	return migratedTemplate.dsns
}

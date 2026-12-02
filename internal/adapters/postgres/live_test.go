package postgres

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

const (
	projectA = "00000000-0000-4000-8000-0000000000a2"
	projectB = "00000000-0000-4000-8000-0000000000b2"
)

var scopeA = TenantScope{
	OrgID:     "00000000-0000-4000-8000-00000000000a",
	SubjectID: "00000000-0000-4000-8000-0000000000a1",
	RequestID: "00000000-0000-4000-8000-0000000000c1",
}

func TestOpen_ActualRoleLogins(t *testing.T) {
	for _, role := range []Role{API, Worker, Gateway, Signer, Recovery} {
		t.Run(string(role), func(t *testing.T) {
			ctx, store := openFixture(t, role)
			var identity, login, searchPath string
			err := store.pool.QueryRow(ctx, "SELECT current_user, session_user, current_setting('search_path')").Scan(&identity, &login, &searchPath)
			requireOK(t, err)
			actor := strings.TrimPrefix(string(role), "codename_")
			if identity != string(role) || login != actor+"_login" || searchPath != "pg_catalog,codename,pg_temp" {
				t.Fatalf("unexpected role identity or search path: %q, %q, %q", identity, login, searchPath)
			}
		})
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	db, err := Open(ctx, fixtureDSN(t, API), Worker, 1)
	if db != nil || !errors.Is(err, ErrRoleConnection) {
		t.Fatalf("API login accepted as worker: %v", err)
	}
}

func TestTenantTx_CommitAndReuse(t *testing.T) {
	ctx, store := openFixture(t, API)
	before := idleBackend(t, ctx, store)
	const inserted = "00000000-0000-4000-8000-0000000000c3"
	err := store.InTenantTx(ctx, scopeA, ReadWrite, func(ctx context.Context, tx TenantTx) error {
		session := tx.Session()
		if session.Scope() != scopeA || session.PrincipalID() != scopeA.SubjectID || session.TraceID() != scopeA.RequestID {
			return errors.New("transaction scope metadata differs")
		}
		read, err := tx.OrganizationName(ctx)
		if err != nil || read != "org-a" {
			return fmt.Errorf("scoped organization = %q: %w", read, err)
		}
		return insertProject(ctx, tx, scopeA.OrgID, inserted, "committed")
	})
	requireOK(t, err)
	requireSameBackend(t, ctx, store, before)
	checkProject(t, ctx, store, inserted, "committed")
	checkProject(t, ctx, store, projectB, "")
}

func TestTenantTx_RollbackAndReuse(t *testing.T) {
	ctx, store := openFixture(t, API)
	before := idleBackend(t, ctx, store)
	const inserted = "00000000-0000-4000-8000-0000000000c4"
	callbackErr := errors.New("fixture requests rollback")
	err := store.InTenantTx(ctx, scopeA, ReadWrite, func(ctx context.Context, tx TenantTx) error {
		if err := insertProject(ctx, tx, scopeA.OrgID, inserted, "rolled-back"); err != nil {
			return err
		}
		return callbackErr
	})
	if !errors.Is(err, callbackErr) {
		t.Fatalf("callback error lost: %v", err)
	}
	requireSameBackend(t, ctx, store, before)
	checkProject(t, ctx, store, inserted, "")
}

func TestTenantTx_CanceledAndReuse(t *testing.T) {
	ctx, store := openFixture(t, API)
	before := idleBackend(t, ctx, store)
	const inserted = "00000000-0000-4000-8000-0000000000c5"
	canceled, cancel := context.WithCancel(ctx)
	defer cancel()
	err := store.InTenantTx(canceled, scopeA, ReadWrite, func(ctx context.Context, tx TenantTx) error {
		if err := insertProject(ctx, tx, scopeA.OrgID, inserted, "canceled"); err != nil {
			return err
		}
		cancel()
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled transaction error = %v", err)
	}
	requireSameBackend(t, ctx, store, before)
	checkProject(t, ctx, store, inserted, "")
}

func TestTenantTx_ReadOnly(t *testing.T) {
	ctx, store := openFixture(t, API)
	err := store.InTenantTx(ctx, scopeA, ReadOnly, func(ctx context.Context, tx TenantTx) error {
		return insertProject(ctx, tx, scopeA.OrgID, "00000000-0000-4000-8000-0000000000c6", "read-only")
	})
	requireState(t, err, "25006")
	checkProject(t, ctx, store, projectA, "proj-a")
}

func TestTenantTx_BoundSessionAndForeignKey(t *testing.T) {
	ctx, store := openFixture(t, API)
	err := store.InTenantTx(ctx, scopeA, ReadWrite, func(ctx context.Context, tx TenantTx) error {
		db := tx.(*tenantTx).queries
		_, err := db.GetProjectName(ctx, sqlgen.GetProjectNameParams{OrgID: mustID(scopeA.OrgID), ProjectID: mustID(projectB)})
		if !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("other tenant project visible: %w", err)
		}
		_, err = tx.ProjectName(ctx, "invalid-uuid")
		if !errors.Is(err, ErrTenantScope) {
			return fmt.Errorf("invalid project ID accepted: %w", err)
		}
		return insertProject(ctx, tx, "00000000-0000-4000-8000-00000000000b",
			"00000000-0000-4000-8000-0000000000c7", "cross-tenant")
	})
	requireState(t, err, "42501")

	err = store.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var count int
		scope := sqlgen.SetTenantScopeParams{OrgID: mustID(scopeA.OrgID), SubjectID: mustID(scopeA.SubjectID)}
		if err := sqlgen.New(tx).SetTenantScope(ctx, scope); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `
			SELECT count(*) FROM projects
			WHERE current_setting('app.org_id') = $1 AND current_setting('app.subject_id') = $2
		`, scopeA.OrgID, scopeA.SubjectID).Scan(&count)
		if err != nil || count < 1 {
			return fmt.Errorf("organization or subject GUC missing: count %d: %w", count, err)
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO environments (org_id, project_id, id, name)
			VALUES ($1, $2, '00000000-0000-4000-8000-0000000000c8', 'foreign-project')
		`, mustID(scopeA.OrgID), mustID(projectB))
		return err
	})
	requireState(t, err, "23503")
}

func TestTenantTx_UnknownRollbackDiscardsConnection(t *testing.T) {
	ctx, store := openFixture(t, API)
	before := idleBackend(t, ctx, store)
	lost := errors.New("fixture closes the transaction connection")
	err := store.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		requireOK(t, tx.Conn().Close(ctx))
		return lost
	})
	if !errors.Is(err, lost) || !strings.Contains(err.Error(), "could not roll back") {
		t.Fatalf("rollback failure not preserved: %v", err)
	}
	if after := idleBackend(t, ctx, store); after == before {
		t.Fatal("the closed connection returned to the pool")
	}
}

func openFixture(t *testing.T, role Role) (context.Context, *Store) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	store, err := Open(ctx, fixtureDSN(t, role), role, 1)
	requireOK(t, err)
	t.Cleanup(store.Close)
	return ctx, store
}

func fixtureDSN(t *testing.T, role Role) string {
	t.Helper()
	dsn := os.Getenv("CN_TEST_PG_" + strings.ToUpper(strings.TrimPrefix(string(role), "codename_")) + "_DSN")
	if dsn == "" {
		t.Skip("run make test-migrations for the disposable PostgreSQL fixture")
	}
	return dsn
}

func idleBackend(t *testing.T, ctx context.Context, store *Store) uint32 {
	t.Helper()
	var pid uint32
	var clear bool
	var visible int
	err := store.pool.QueryRow(ctx, `
		SELECT pg_backend_pid(),
			nullif(current_setting('app.org_id', true), '') IS NULL
			AND nullif(current_setting('app.subject_id', true), '') IS NULL,
			(SELECT count(*) FROM projects)
	`).Scan(&pid, &clear, &visible)
	requireOK(t, err)
	if !clear || visible != 0 {
		t.Fatalf("connection returned with tenant scope: unset=%t, rows=%d", clear, visible)
	}
	return pid
}

func requireSameBackend(t *testing.T, ctx context.Context, store *Store, before uint32) {
	t.Helper()
	if after := idleBackend(t, ctx, store); after != before {
		t.Fatalf("pool reused a different backend: %d → %d", before, after)
	}
}

func insertProject(ctx context.Context, tx TenantTx, organization, project, name string) error {
	params := sqlgen.InsertProjectParams{OrgID: mustID(organization), ProjectID: mustID(project), Name: name}
	return tx.(*tenantTx).queries.InsertProject(ctx, params)
}

func checkProject(t *testing.T, ctx context.Context, store *Store, project, expected string) {
	t.Helper()
	err := store.InTenantTx(ctx, scopeA, ReadOnly, func(ctx context.Context, tx TenantTx) error {
		name, err := tx.ProjectName(ctx, project)
		if expected == "" && errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil || name != expected {
			return fmt.Errorf("project = %q, want %q: %w", name, expected, err)
		}
		return nil
	})
	requireOK(t, err)
}

func requireOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func requireState(t *testing.T, err error, want string) {
	t.Helper()
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.Code != want {
		t.Fatalf("error = %v, want PostgreSQL SQLSTATE %s", err, want)
	}
}

func mustID(value string) pgtype.UUID {
	id, _ := parseID(value)
	return id
}

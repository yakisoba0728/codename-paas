package postgres

// R1V adversarial checks (IR-1 independent verification). They run inside the
// disposable PostgreSQL 18.7 fixture that test/integration/postgres provisions
// (make test-migrations) and skip without -postgres-fixture.

import (
	"context"
	"errors"
	"net/url"
	"testing"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	r1vOrgB     = "00000000-0000-4000-8000-00000000000b"
	r1vSubjectB = "00000000-0000-4000-8000-0000000000b1"
)

func r1vScoped(ctx context.Context, store *Store, org, subject string, fn func(pgx.Tx) error) error {
	return store.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := sqlgen.New(tx).SetTenantScope(ctx, sqlgen.SetTenantScopeParams{OrgID: mustID(org), SubjectID: mustID(subject)}); err != nil {
			return err
		}
		return fn(tx)
	})
}

func r1vState(err error) string {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		return pg.Code
	}
	return ""
}

// 교차 조직의 실제 행을 읽고 쓰는 시도는 보이지 않거나 42501로 거부되어야 한다.
func TestR1V_CrossOrganizationRealRows(t *testing.T) {
	for _, role := range []Role{API, Worker} {
		t.Run(string(role), func(t *testing.T) {
			ctx, store := openFixture(t, role)
			err := r1vScoped(ctx, store, orgA, subjectA, func(tx pgx.Tx) error {
				var foreign, total int
				if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE org_id <> $1), count(*) FROM projects`, mustID(orgA)).Scan(&foreign, &total); err != nil {
					return err
				}
				if foreign != 0 || total == 0 {
					t.Errorf("projects visible under org A: foreign=%d total=%d", foreign, total)
				}
				var plans int
				if err := tx.QueryRow(ctx, `SELECT count(*) FROM change_plans WHERE org_id = $1`, mustID(r1vOrgB)).Scan(&plans); err != nil {
					return err
				}
				if plans != 0 {
					t.Errorf("org B plans visible: %d", plans)
				}
				return nil
			})
			requireOK(t, err)
		})
	}

}

func TestCrossOrganizationProjectsRemainUnchanged(t *testing.T) {
	ctx, store := openFixture(t, API)
	// 다른 조직 행 UPDATE는 0행이어야 한다.
	err := r1vScoped(ctx, store, orgA, subjectA, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE projects SET name = 'fixture changed' WHERE org_id = $1`, mustID(r1vOrgB))
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 0 {
			t.Errorf("cross-organization UPDATE touched %d rows", tag.RowsAffected())
		}
		return errors.New("r1v rollback")
	})
	if err == nil || err.Error() != "r1v rollback" {
		t.Fatalf("unexpected cross-organization UPDATE result: %v", err)
	}
	// 자기 행을 다른 조직으로 옮기는 UPDATE는 WITH CHECK로 거부되어야 한다.
	err = r1vScoped(ctx, store, orgA, subjectA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE projects SET org_id = $1 WHERE id = $2`, mustID(r1vOrgB), mustID(projectA))
		return err
	})
	if r1vState(err) != "42501" {
		t.Fatalf("moving a row to another organization: %v", err)
	}
	// DELETE는 API에 권한이 없어야 한다.
	err = r1vScoped(ctx, store, orgA, subjectA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM projects WHERE org_id = $1`, mustID(r1vOrgB))
		return err
	})
	if r1vState(err) != "42501" {
		t.Fatalf("cross-organization DELETE: %v", err)
	}
	// 조직 B 범위에서 원래 행이 그대로인지 확인한다.
	err = r1vScoped(ctx, store, r1vOrgB, r1vSubjectB, func(tx pgx.Tx) error {
		var name string
		if err := tx.QueryRow(ctx, `SELECT name FROM projects WHERE id = $1`, mustID(projectB)).Scan(&name); err != nil {
			return err
		}
		if name != "proj-b" {
			t.Errorf("org B project changed: %q", name)
		}
		return nil
	})
	requireOK(t, err)
}

// 범위 누락·손상 GUC는 0행 또는 오류로 닫혀야 한다.
func TestR1V_MissingOrMalformedScope(t *testing.T) {
	ctx, store := openFixture(t, API)
	err := store.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var visible int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM projects`).Scan(&visible); err != nil {
			return err
		}
		if visible != 0 {
			t.Errorf("projects visible without scope: %d", visible)
		}
		_, err := tx.Exec(ctx, `INSERT INTO projects (org_id, id, name) VALUES ($1, '00000000-0000-4000-8000-0000000000f1', 'r1v')`, mustID(orgA))
		return err
	})
	if r1vState(err) != "42501" {
		t.Fatalf("insert without scope: %v", err)
	}
	err = store.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_catalog.set_config('app.org_id', 'not-a-uuid', true)`); err != nil {
			return err
		}
		var visible int
		return tx.QueryRow(ctx, `SELECT count(*) FROM projects`).Scan(&visible)
	})
	if r1vState(err) != "22P02" {
		t.Fatalf("malformed scope: %v", err)
	}
}

// 실제 api 로그인에서 역할 전환·권한 상승을 시도한다.
func TestR1V_RoleEscalationAttempts(t *testing.T) {
	ctx, store := openFixture(t, API)
	attempts := []struct{ name, sql string }{
		{"SET ROLE migrator", `SET ROLE codename_migrator`},
		{"SET ROLE worker", `SET ROLE codename_worker`},
		{"SET ROLE signer", `SET ROLE codename_signer`},
		{"SET ROLE recovery", `SET ROLE codename_recovery`},
		{"SET SESSION AUTHORIZATION", `SET SESSION AUTHORIZATION codename_migrator`},
		{"set_config role", `SELECT pg_catalog.set_config('role', 'codename_signer', false)`},
		{"disable RLS", `ALTER TABLE codename.projects DISABLE ROW LEVEL SECURITY`},
		{"no force RLS", `ALTER TABLE codename.projects NO FORCE ROW LEVEL SECURITY`},
		{"create policy", `CREATE POLICY r1v ON codename.projects USING (true)`},
		{"create function", `CREATE FUNCTION codename.r1v() RETURNS int LANGUAGE sql AS 'SELECT 1'`},
		{"temp table", `CREATE TEMP TABLE r1v (i int)`},
		{"grant role", `GRANT codename_migrator TO api_login`},
		{"secret ciphertext", `SELECT ciphertext FROM codename.secret_payloads`},
	}
	for _, attempt := range attempts {
		t.Run(attempt.name, func(t *testing.T) {
			err := store.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
				_, err := tx.Exec(ctx, attempt.sql)
				return err
			})
			if state := r1vState(err); state != "42501" && state != "42P01" {
				t.Fatalf("%s: %v", attempt.name, err)
			}
		})
	}
	// RESET ROLE 뒤의 로그인 역할은 업무 표에 접근할 수 없어야 한다.
	err := store.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `RESET ROLE`); err != nil {
			return err
		}
		var who string
		if err := tx.QueryRow(ctx, `SELECT current_user`).Scan(&who); err != nil {
			return err
		}
		if who != "api_login" {
			t.Errorf("RESET ROLE identity = %q", who)
		}
		_, err := tx.Exec(ctx, `SELECT count(*) FROM codename.projects`)
		return err
	})
	if r1vState(err) != "42501" {
		t.Fatalf("login role reads business tables after RESET ROLE: %v", err)
	}
}

// Session-level scope and role changes must be cleared before reuse.
func TestPoolDiscardsDirtySessionState(t *testing.T) {
	ctx, store := openFixture(t, API)
	before := idleBackend(t, ctx, store)
	err := store.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `SELECT pg_catalog.set_config('app.org_id', $1, false)`, r1vOrgB)
		return err
	})
	requireOK(t, err)
	var pid uint32
	var org string
	var visible int
	err = store.pool.QueryRow(ctx, `SELECT pg_backend_pid(), coalesce(current_setting('app.org_id', true), ''), (SELECT count(*) FROM projects)`).Scan(&pid, &org, &visible)
	requireOK(t, err)
	t.Logf("R1V pooled connection after session-level set_config: same backend=%t app.org_id=%q visible projects=%d", pid == before, org, visible)
	if org != "" || visible != 0 {
		t.Errorf("R1V-POOL: the pool reused a connection that still carries org B scope (no reset or verification on release)")
	}

	err = store.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `SET ROLE NONE`)
		return err
	})
	requireOK(t, err)
	var who string
	err = store.pool.QueryRow(ctx, `SELECT current_user`).Scan(&who)
	requireOK(t, err)
	t.Logf("R1V pooled connection after SET ROLE NONE: current_user=%q", who)
	if who != string(API) {
		t.Errorf("R1V-POOL: the pool reused a connection whose role changed to %q", who)
	}
}

// 로그인 역할이 스스로 역할 기본값을 영속시킬 수 있는지 확인한다.
func TestR1V_LoginRoleDefaultsPersistence(t *testing.T) {
	ctx, store := openFixture(t, API)
	err := store.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `RESET ROLE`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `ALTER ROLE api_login SET app.org_id = '`+r1vOrgB+`'`)
		return err
	})
	if r1vState(err) != "42501" {
		t.Fatalf("unexpected role-default result: %v", err)
	}
}

// 청사진 §일반 관리 HTTP·DB: statement 3초·lock 1초.
func TestR1V_StatementAndLockTimeouts(t *testing.T) {
	ctx, holder := openFixture(t, API)
	var statement, lock, idle string
	err := r1vScoped(ctx, holder, orgA, subjectA, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT current_setting('statement_timeout'), current_setting('lock_timeout'), current_setting('idle_in_transaction_session_timeout')`).Scan(&statement, &lock, &idle)
	})
	requireOK(t, err)
	t.Logf("R1V session timeouts: statement_timeout=%s lock_timeout=%s idle_in_transaction_session_timeout=%s", statement, lock, idle)

	if statement != "3s" || lock != "1s" || idle != "15s" {
		t.Fatalf("unexpected API timeouts: %s, %s, %s", statement, lock, idle)
	}
	conn, err := holder.pool.Acquire(ctx)
	requireOK(t, err)
	defer conn.Release()
	tx, err := conn.Begin(ctx)
	requireOK(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, "LOCK TABLE codename.projects IN ROW EXCLUSIVE MODE")
	requireOK(t, err)
	_, waiter := openFixture(t, API)
	err = waiter.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "LOCK TABLE codename.projects IN SHARE ROW EXCLUSIVE MODE")
		return databaseError("could not lock projects", err)
	})
	if r1vState(err) != "55P03" || errcode.Of(err) != errcode.PLATFORM002 {
		t.Fatalf("lock wait did not return a retryable timeout: %v", err)
	}
	err = waiter.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "SELECT pg_catalog.pg_sleep(5)")
		return databaseError("statement did not finish", err)
	})
	if r1vState(err) != "57014" || errcode.Of(err) != errcode.PLATFORM002 {
		t.Fatalf("long statement did not return a retryable timeout: %v", err)
	}
}

// Tenant transactions use the request ID assigned at ingress.
func TestR1V_RequestIDContextKeys(t *testing.T) {
	ctx, store := openFixture(t, API)
	request := ports.RequestID{0x51}
	err := store.InTenantTx(ports.WithRequestID(ctx, request), scopeA, ports.ReadOnly, func(ctx context.Context, tx ports.TenantTx) error {
		if tx.Session().TraceID() != request {
			t.Errorf("R1V-REQID: tenant session trace = %x; plans.transact would return E-AUTH-002 for request %x", tx.Session().TraceID(), request)
		}
		return nil
	})
	requireOK(t, err)
}

func TestOpenIgnoresCallerStartupOptions(t *testing.T) {
	ctx := t.Context()
	dsn, err := url.Parse(fixtureDSN(t, API))
	requireOK(t, err)
	params := dsn.Query()
	params.Set("options", "-c search_path=public -c app.org_id="+r1vOrgB)
	params.Set("app.subject_id", r1vSubjectB)
	dsn.RawQuery = params.Encode()
	store, err := Open(ctx, dsn.String(), API, 1)
	requireOK(t, err)
	defer store.Close()
	idleBackend(t, ctx, store)
}

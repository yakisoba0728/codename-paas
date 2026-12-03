//go:build integration

package queue_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/queue"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	installation = ports.ID{6: 0x40, 8: 0x80, 15: 1}
	orgA         = ports.ID{6: 0x40, 8: 0x80, 15: 10}
	orgB         = ports.ID{6: 0x40, 8: 0x80, 15: 11}
	actor        = ports.ID{6: 0x40, 8: 0x80, 15: 0xa1}
	holderA      = ports.ID{6: 0x40, 8: 0x80, 15: 0x31}
	holderB      = ports.ID{6: 0x40, 8: 0x80, 15: 0x32}
	target       = ports.ID{6: 0x40, 8: 0x80, 15: 0xa5}
	agent        = ports.ID{6: 0x40, 8: 0x80, 15: 0xa6}
	resource     = ports.ID{6: 0x40, 8: 0x80, 15: 0xa8}
	session      = ports.ID{6: 0x40, 8: 0x80, 15: 0xc2}
)

const leaseTTL = 2 * time.Second

type fixture struct {
	ctx        context.Context
	admin      *pgxpool.Pool
	api        *postgres.Store
	worker     *postgres.Store
	gateway    *postgres.Store
	dispatcher ports.Dispatcher
	binder     ports.TxBinder
	dsns       map[string]string
	kind       string
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		var pg *pgconn.PgError
		if errors.As(err, &pg) {
			t.Fatalf("%v [%s] %s", err, pg.Code, pg.Message)
		}
		t.Fatal(err)
	}
}

func file(t *testing.T, path string) string {
	t.Helper()
	bytes, err := os.ReadFile(path)
	must(t, err)
	return string(bytes)
}

// migrationStatements splits a goose Up section the way goose runs it. A
// transactional migration runs as one multi-statement string. A NO
// TRANSACTION migration runs each statement on its own, because CREATE INDEX
// CONCURRENTLY cannot run inside a transaction block; a statement ends at a
// line ending in a semicolon outside StatementBegin and StatementEnd.
func migrationStatements(up string) []string {
	if !strings.Contains(up, "-- +goose NO TRANSACTION") {
		return []string{up}
	}
	var statements []string
	var current strings.Builder
	block := false
	for line := range strings.Lines(up) {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "-- +goose StatementBegin"):
			block = true
		case strings.HasPrefix(trimmed, "-- +goose StatementEnd"):
			block = false
			statements = append(statements, current.String())
			current.Reset()
		case strings.HasPrefix(trimmed, "-- +goose"):
		default:
			current.WriteString(line)
			if !block && strings.HasSuffix(trimmed, ";") {
				statements = append(statements, current.String())
				current.Reset()
			}
		}
	}
	return statements
}

func rawPool(t *testing.T, ctx context.Context, dsn, role string) *pgxpool.Pool {
	t.Helper()
	cfg, err := pgxpool.ParseConfig(dsn)
	must(t, err)
	cfg.MaxConns = 6
	cfg.ConnConfig.RuntimeParams["search_path"] = "codename,pg_catalog"
	if role != "" {
		cfg.ConnConfig.RuntimeParams["role"] = "codename_" + role
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	must(t, err)
	t.Cleanup(pool.Close)
	if pool.Ping(ctx) != nil {
		t.Fatal("fixture connection failed")
	}
	return pool
}

func setup(t *testing.T, kind string) *fixture {
	t.Helper()
	ctx, adminDSN := testkit.Postgres(t)
	admin := rawPool(t, ctx, adminDSN, "")
	database := pgx.Identifier{"codename_test"}.Sanitize()
	exec(t, ctx, admin, testkit.PostgresRoleSQL(t, "../../../db", admin.Config().ConnConfig.Database, true))
	exec(t, ctx, admin, "REVOKE CONNECT, TEMP ON DATABASE "+database+" FROM PUBLIC; REVOKE CREATE ON SCHEMA public FROM PUBLIC;")
	dsns := make(map[string]string)
	for _, role := range []string{"migrator", "api", "worker", "gateway", "signer", "recovery"} {
		login, password := role+"_queue_login", rand.Text()
		exec(t, ctx, admin, fmt.Sprintf("CREATE ROLE %s LOGIN NOINHERIT PASSWORD '%s'; "+
			"GRANT codename_%s TO %s WITH INHERIT FALSE, SET TRUE; GRANT CONNECT ON DATABASE %s TO %s;",
			login, password, role, login, database, login))
		u, err := url.Parse(adminDSN)
		must(t, err)
		u.User = url.UserPassword(login, password)
		dsns[role] = u.String()
	}
	migrator := rawPool(t, ctx, dsns["migrator"], "migrator")
	migrations, err := filepath.Glob("../../../db/migrations/[0-9]*.sql")
	must(t, err)
	for _, migration := range migrations {
		up, _, found := strings.Cut(file(t, migration), "-- +goose Down")
		if !found {
			t.Fatalf("missing migration boundary: %s", migration)
		}
		for _, statement := range migrationStatements(up) {
			exec(t, ctx, migrator, statement)
		}
	}

	if kind == "river" {
		must(t, queue.Migrate(ctx, migrator))
		acl := strings.Replace(file(t, "../../../db/river-access.sql"), `:'INSTALLATION_ID'`, "'"+installation.String()+"'", 1)
		exec(t, ctx, migrator, acl)
	} else {
		exec(t, ctx, migrator, referenceDDL)
	}
	seed := file(t, "../postgres/testdata/seed.sql")
	before, remaining, _ := strings.Cut(seed, "\n\\set d32 ")
	_, after, _ := strings.Cut(remaining, "\n")
	exec(t, ctx, admin, before+"\n"+strings.ReplaceAll(after, ":d32", "decode(repeat('ab',32),'hex')"))
	worker, dispatcher, binder := openConsumer(t, ctx, dsns["worker"], kind)
	api, err := postgres.Open(ctx, dsns["api"], postgres.API, 4)
	must(t, err)
	t.Cleanup(api.Close)
	gateway, err := postgres.Open(ctx, dsns["gateway"], postgres.Gateway, 2)
	must(t, err)
	t.Cleanup(gateway.Close)
	return &fixture{ctx: ctx, admin: admin, api: api, worker: worker, gateway: gateway, dispatcher: dispatcher, binder: binder, dsns: dsns, kind: kind}
}

func openConsumer(t *testing.T, ctx context.Context, dsn, kind string) (*postgres.Store, ports.Dispatcher, ports.TxBinder) {
	t.Helper()
	store, err := postgres.OpenWorker(ctx, dsn, installation, 12, leaseTTL)
	must(t, err)
	t.Cleanup(store.Close)
	if kind == "reference" {
		binder := store.DispatchBinder(referenceEnqueue)
		return store, reference{pool: store.QueuePool(), binder: binder}, binder
	}
	river, err := queue.NewRiver(store.QueuePool(), store.DispatchBinder, queue.RiverConfig{
		JobTimeout: 4 * time.Second, RescueStuckJobsAfter: 5 * time.Second, PollInterval: 100 * time.Millisecond,
	})
	must(t, err)
	return store, river, store.DispatchBinder(river.Enqueue)
}

func exec(t *testing.T, ctx context.Context, pool *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	_, err := pool.Exec(ctx, sql, args...)
	must(t, err)
}

func notice(org, outbox, operation ports.ID, step uint32, generation uint64) ports.DispatchNotice {
	return ports.DispatchNotice{
		DispatchRef: ports.DispatchRef{OrganizationID: org, OutboxID: outbox},
		OperationID: ports.OperationID(operation), Step: work.StepNumber(step), TrustGeneration: work.Generation(generation),
	}
}

func (f *fixture) newOperation(t *testing.T, row byte, generation uint64, node bool) ports.DispatchNotice {
	t.Helper()
	id := func(kind byte) ports.ID { return ports.ID{0: kind, 6: 0x40, 8: 0x80, 15: row} }
	n := notice(orgA, id(2), id(3), 0, generation)
	pool := rawPool(t, f.ctx, f.dsns["api"], "api")
	tx, err := pool.Begin(f.ctx)
	must(t, err)
	defer func() { _ = tx.Rollback(f.ctx) }()
	_, err = tx.Exec(f.ctx, "SELECT set_config('app.org_id',$1,true)", orgA.String())
	must(t, err)
	_, err = tx.Exec(f.ctx, `INSERT INTO change_plans
		(org_id,id,actor_id,actor_kind,action,subject_kind,subject_id,input_digest,diff_digest,
		 plan_digest,typed_input,sanitized_diff,base_generation,base_policy_generation,trust_generation,
		 risk_level,impact,change_count,phase,expires_at)
		SELECT $1,$2,$3,'human','queue-test','organization',$1,d,d,d,'{}','[]',1,1,$4,
			'change','instant',1,'Applied',clock_timestamp()+interval '1 minute'
		FROM (SELECT decode(repeat('ab',32),'hex') AS d) digest`, orgA.String(), id(1).String(), actor.String(), int64(generation))
	must(t, err)
	_, err = tx.Exec(f.ctx, `INSERT INTO operations (org_id,id,plan_id,plan_digest,actor_id,subject_kind,
		subject_id,action,scope_kind,authority,authority_ref,trust_generation,policy_generation)
		VALUES ($1,$2,$3,decode(repeat('ab',32),'hex'),$4,'organization',$1,'queue-test','organization','managed',$4,$5,1)`,
		orgA.String(), id(3).String(), id(1).String(), actor.String(), int64(generation))
	must(t, err)
	must(t, tx.Commit(f.ctx))
	var agentID, targetID ports.ID
	if node {
		agentID, targetID = agent, target
	}
	must(t, f.worker.EnsureStep(f.ctx, key(n, holderA), sha256.Sum256([]byte("fixture work")), targetID, agentID))
	return n
}

func (f *fixture) accept(t *testing.T, n ports.DispatchNotice, rollback error) error {
	t.Helper()
	return f.api.InTenantTx(f.ctx, tenant(t, n.OrganizationID), ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		if err := tx.Outbox().InsertNotice(ctx, n); err != nil {
			return err
		}
		return rollback
	})
}

func (f *fixture) jobs(t *testing.T, n ports.DispatchNotice) (int, string, int) {
	t.Helper()
	q := "SELECT count(*),coalesce(max(state::text),''),coalesce(max(attempt),0) FROM codename_queue."
	if f.kind == "river" {
		q += "river_job WHERE args->>'outbox_id'=$1"
	} else {
		q += "delivery WHERE outbox_id::text=$1"
	}
	var count, attempt int
	var state string
	must(t, f.admin.QueryRow(f.ctx, q, n.OutboxID.String()).Scan(&count, &state, &attempt))
	return count, state, attempt
}

func tenant(t *testing.T, org ports.ID) ports.TenantScope {
	t.Helper()
	subject, err := model.NewSubject(model.SubjectID(actor), model.SubjectHuman)
	must(t, err)
	scope, err := model.NewTenantScope(subject, work.ScopeOrganization, model.ScopeRef{OrganizationID: org, InstallationID: installation})
	must(t, err)
	return scope
}

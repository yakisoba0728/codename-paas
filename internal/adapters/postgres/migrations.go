package postgres

import (
	"context"
	"errors"
	"strings"

	"github.com/codename-dev/codename/db"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Migrations is the installation migration executor's migrator session. One
// connection holds the executor lock from the first precheck to the last
// post-check (12 §4.4).
type Migrations struct {
	store *Store
	conn  *pgxpool.Conn
}

// LockMigrations takes the executor lock without waiting in PostgreSQL. A
// waiting statement keeps a snapshot that a running CREATE INDEX CONCURRENTLY
// waits for, a deadlock that PostgreSQL does not detect (D-058, B.13.5).
func LockMigrations(ctx context.Context, dsn string) (*Migrations, error) {
	store, err := Open(ctx, dsn, Migrator, 3)
	if err != nil {
		return nil, err
	}
	m := &Migrations{store: store}
	if m.conn, err = store.pool.Acquire(ctx); err != nil {
		store.Close()
		return nil, databaseError("could not acquire the migration session", err)
	}
	var locked bool
	if err := m.conn.QueryRow(ctx, "SELECT pg_try_advisory_lock(hashtextextended('codename.migrations', 0))").Scan(&locked); err != nil || !locked {
		m.Close(ctx)
		if err != nil {
			return nil, databaseError("could not take the migration executor lock", err)
		}
		return nil, ports.ErrMigrationBusy
	}
	return m, nil
}

// Pool lets queue.Migrate run as the migrator role.
func (m *Migrations) Pool() *pgxpool.Pool { return m.store.pool }

func (m *Migrations) InstallQueueAccess(ctx context.Context, installation work.ID) error {
	if installation == (work.ID{}) {
		return errInstallDatabase
	}
	var policies, matching int
	err := m.conn.QueryRow(ctx, `SELECT count(*)::integer, count(*) FILTER (WHERE
	    pg_get_expr(p.polqual,p.polrelid)=format('(current_setting(%L::text, true) = %L::text)',
		'app.queue_installation_id',$1::text))::integer
		FROM pg_policy p JOIN pg_class c ON c.oid=p.polrelid
		WHERE c.relnamespace='codename_queue'::regnamespace AND p.polname='queue_delivery'
	`, installation.String()).Scan(&policies, &matching)
	if err != nil {
		return databaseError("could not verify the River installation binding", err)
	}
	if policies == 4 && matching == policies {
		return nil
	}
	if policies != 0 {
		return errors.New("the River queue policies do not match this installation")
	}
	script := strings.ReplaceAll(db.InstallRiverAccess, `:'INSTALLATION_ID'`, "'"+installation.String()+"'")
	_, err = m.conn.Exec(ctx, script)
	return databaseError("could not install the River access policy", err)
}

// Applied counts goose's records of each applied migration version. A
// database that goose never migrated has none.
func (m *Migrations) Applied(ctx context.Context) (map[int64]int, error) {
	applied := map[int64]int{}
	var exists bool
	err := m.conn.QueryRow(ctx, "SELECT to_regclass('codename_migrations.goose_db_version') IS NOT NULL").Scan(&exists)
	if err != nil || !exists {
		return applied, databaseError("could not read the migration history", err)
	}
	rows, err := m.conn.Query(ctx, `SELECT version_id, count(*)::int FROM codename_migrations.goose_db_version
WHERE version_id > 0 AND is_applied GROUP BY version_id`)
	if err != nil {
		return nil, databaseError("could not read the migration history", err)
	}
	var version int64
	var count int
	_, err = pgx.ForEachRow(rows, []any{&version, &count}, func() error {
		applied[version] = count
		return nil
	})
	return applied, databaseError("could not read the migration history", err)
}

// Close ends the migrator session, which also releases the executor lock
// after a failure or cancellation.
func (m *Migrations) Close(ctx context.Context) {
	if m.conn != nil {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackBudget)
		defer cancel()
		_ = m.conn.Hijack().Close(cleanup)
	}
	m.store.Close()
}

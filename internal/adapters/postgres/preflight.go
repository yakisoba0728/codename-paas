package postgres

import (
	"context"
	"crypto/rand"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

var (
	ErrExternalPrimary = errors.New("installation requires a writable PostgreSQL 18 server")
	ErrRestoreRole     = errors.New("restore login requires SET membership in codename_migrator and permission to create schemas in the target database")
	ErrBackupRole      = errors.New("installation administrator cannot create the BYPASSRLS backup role")
)

// CheckExternalInstallation proves the installer can create a backup role on the
// selected primary. The probe is rolled back before the connection is closed.
func CheckExternalInstallation(ctx context.Context, dsn string) error {
	return checkExternalDatabase(ctx, dsn, probeBackupRole)
}

func CheckExternalRestore(ctx context.Context, dsn string) error {
	return checkExternalDatabase(ctx, dsn, checkRestoreMembership)
}

func checkRestoreMembership(ctx context.Context, conn *pgx.Conn) error {
	var allowed bool
	err := conn.QueryRow(ctx, `SELECT COALESCE(pg_has_role(current_user, to_regrole('codename_migrator'), 'SET'), false)
		AND has_database_privilege(current_user,current_database(),'CREATE')`).Scan(&allowed)
	if err != nil {
		return databaseError("restore database role check failed", err)
	}
	if !allowed {
		return ErrRestoreRole
	}
	return nil
}

func checkExternalDatabase(ctx context.Context, dsn string, check func(context.Context, *pgx.Conn) error) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return databaseError("installation database connection failed", err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = conn.Close(cleanup)
	}()
	var writable bool
	err = conn.QueryRow(ctx, `SELECT current_setting('server_version_num')::int / 10000 = 18
		AND NOT pg_is_in_recovery() AND current_setting('transaction_read_only') = 'off'`).Scan(&writable)
	if err != nil {
		return databaseError("installation database server check failed", err)
	}
	if !writable {
		return ErrExternalPrimary
	}
	return check(ctx, conn)
}

func probeBackupRole(ctx context.Context, conn *pgx.Conn) error {
	tx, err := conn.Begin(ctx)
	if err != nil {
		return databaseError("installation database role probe could not start", err)
	}
	role := pgx.Identifier{"codename_backup_preflight_" + rand.Text()}.Sanitize()
	_, probeErr := tx.Exec(ctx, "CREATE ROLE "+role+" NOLOGIN NOINHERIT BYPASSRLS")
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := tx.Rollback(cleanup); err != nil {
		return databaseError("installation database role probe rollback failed", err)
	}
	var pgErr *pgconn.PgError
	if errors.As(probeErr, &pgErr) && pgErr.Code == "42501" {
		return ErrBackupRole
	}
	return databaseError("installation database role probe failed", probeErr)
}

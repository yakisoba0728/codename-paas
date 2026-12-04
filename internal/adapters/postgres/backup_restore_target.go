package postgres

import (
	"context"
	"errors"
	"net/url"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

// OnEmptyBackupTarget locks a deliberately provisioned rehearsal database until
// the dump is applied and the optional verification callback has completed.
func OnEmptyBackupTarget(ctx context.Context, dsn, passfile string, restore, verify func(context.Context) error) error {
	return onEmptyBackupTarget(ctx, dsn, passfile, restore, verify, nil, false)
}

type RestoreLoginPlan struct {
	AdminDSN string
	Logins   []LoginReplacement
	Evidence *ports.BackupDatabaseEvidence
}

// OnImportedBackupTarget verifies the restored schema before committing the local restore lock.
func OnImportedBackupTarget(ctx context.Context, dsn, passfile string,
	restore, lock func(context.Context) error, loginPlan RestoreLoginPlan, dbaPrepared bool,
) error {
	if lock == nil || !SameRestoreDatabase(dsn, loginPlan.AdminDSN) {
		return errcode.BACKUP001
	}
	return onEmptyBackupTarget(ctx, dsn, passfile, restore, lock, &loginPlan, !dbaPrepared)
}

func onEmptyBackupTarget(ctx context.Context, dsn, passfile string,
	restore, complete func(context.Context) error, loginPlan *RestoreLoginPlan, prepare bool,
) error {
	connection, err := backupTargetConnection(dsn, passfile)
	if err != nil || restore == nil {
		return errcode.BACKUP001
	}
	conn, err := pgx.Connect(ctx, connection)
	if err != nil {
		return errcode.BACKUP001
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		_ = conn.Close(cleanup)
	}()
	if err := preflightBackupTarget(ctx, conn, prepare); err != nil {
		return err
	}
	if loginPlan != nil {
		if err := checkRestoreLoginIsolation(ctx, loginPlan.AdminDSN, loginPlan.Logins, conn.Config().User, conn.PgConn().PID()); err != nil {
			return err
		}
	}
	if loginPlan != nil && loginPlan.Evidence == nil {
		return restoreEvidenceMismatch("backup manifest has no database evidence")
	}
	if err := restore(ctx); err != nil {
		return err
	}
	var restored bool
	if err := conn.QueryRow(ctx, `SELECT to_regnamespace('codename') IS NOT NULL
		AND to_regnamespace('codename_queue') IS NOT NULL
		AND to_regnamespace('codename_migrations') IS NOT NULL
		AND EXISTS (SELECT FROM pg_roles WHERE rolname='codename_backup' AND rolbypassrls AND NOT rolsuper AND NOT rolcanlogin)`).Scan(&restored); err != nil || !restored {
		return errcode.BACKUP001
	}
	if err := checkPreparedRestore(ctx, conn); err != nil {
		if errors.Is(err, ErrRestoreACL) || errors.Is(err, ErrRestoreRole) || errors.Is(err, errLoginMembership) {
			return errcode.New(errcode.BACKUP001, err)
		}
		return errcode.New(errcode.WORK002, err)
	}
	if loginPlan != nil {
		if err := checkImportedBackupTarget(ctx, conn, *loginPlan); err != nil {
			return err
		}
	}
	if complete != nil {
		return complete(ctx)
	}
	return nil
}

func backupTargetConnection(dsn, passfile string) (string, error) {
	target, err := url.Parse(dsn)
	if err != nil || target.User == nil {
		return "", errcode.BACKUP001
	}
	if _, embedded := target.User.Password(); embedded {
		return "", errcode.BACKUP001
	}
	query := target.Query()
	if query.Get("sslmode") == "" {
		query.Set("sslmode", "verify-full")
	}
	if passfile != "" {
		query.Set("passfile", passfile)
	}
	target.RawQuery = query.Encode()
	return target.String(), nil
}

func preflightBackupTarget(ctx context.Context, conn *pgx.Conn, prepare bool) error {
	if err := checkWritableDatabase(ctx, conn); err != nil {
		return err
	}
	if prepare {
		if err := checkRestorePreparation(ctx, conn); err != nil {
			return err
		}
	}
	if err := checkPreparedRestore(ctx, conn); err != nil {
		return err
	}
	var empty bool
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock(hashtextextended('codename.backup-rehearsal', 0))
        AND NOT EXISTS (SELECT FROM pg_namespace WHERE nspname NOT IN ('pg_catalog','information_schema','public')
            AND left(nspname, 3) <> 'pg_')
        AND NOT EXISTS (SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public')`).Scan(&empty); err != nil || !empty {
		return errcode.BACKUP001
	}
	return nil
}

func checkImportedBackupTarget(ctx context.Context, conn *pgx.Conn, plan RestoreLoginPlan) error {
	if err := checkRestoreLoginIsolation(ctx, plan.AdminDSN, plan.Logins, conn.Config().User, conn.PgConn().PID()); err != nil {
		return err
	}
	return checkRestoredDatabaseEvidence(ctx, plan.AdminDSN, *plan.Evidence)
}

// SameRestoreDatabase requires the archive writer and recovery role to address the same isolated database.
func SameRestoreDatabase(restore, recovery string) bool {
	target, err := pgx.ParseConfig(restore)
	if err != nil {
		return false
	}
	lock, err := pgx.ParseConfig(recovery)
	if err != nil || len(target.Fallbacks) != len(lock.Fallbacks) ||
		target.Host != lock.Host || target.Port != lock.Port || target.Database == "" || target.Database != lock.Database {
		return false
	}
	for index, fallback := range target.Fallbacks {
		if fallback.Host != lock.Fallbacks[index].Host || fallback.Port != lock.Fallbacks[index].Port {
			return false
		}
	}
	return true
}

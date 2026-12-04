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
func OnEmptyBackupTarget(ctx context.Context, dsn, passfile, readerDSN string, restore, verify func(context.Context) error) error {
	var reader string
	if readerDSN != "" {
		config, err := pgx.ParseConfig(readerDSN)
		if err != nil || config.User == "" || !SameRestoreDatabase(dsn, readerDSN) {
			return errcode.BACKUP001
		}
		reader = config.User
	}
	return onEmptyBackupTarget(ctx, dsn, passfile, reader, restore, verify, nil, false)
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
	return onEmptyBackupTarget(ctx, dsn, passfile, "", restore, lock, &loginPlan, !dbaPrepared)
}

func onEmptyBackupTarget(ctx context.Context, dsn, passfile, reader string,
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
		return backupTargetFailure(backupPreflightError{err})
	}
	var checkLogins func(context.Context) error
	if loginPlan == nil {
		checkLogins, err = rehearsalLoginCheck(ctx, conn, reader)
		if err != nil {
			return backupTargetFailure(backupPreflightError{err})
		}
	} else {
		checkLogins = func(ctx context.Context) error {
			return checkRestoreLoginIsolation(ctx, loginPlan.AdminDSN, loginPlan.Logins, conn.Config().User, conn.PgConn().PID())
		}
	}
	if err := checkLogins(ctx); err != nil {
		return backupTargetFailure(backupPreflightError{err})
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
		return backupTargetFailure(err)
	}
	if err := checkLogins(ctx); err != nil {
		return backupTargetFailure(err)
	}
	if loginPlan != nil {
		if err := checkRestoredDatabaseEvidence(ctx, loginPlan.AdminDSN, *loginPlan.Evidence); err != nil {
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

func backupTargetFailure(err error) error {
	switch {
	case errors.Is(err, errcode.BACKUP001):
		return err
	case errors.Is(err, ErrRestoreACL), errors.Is(err, ErrRestoreRole), errors.Is(err, ErrRestorePreparation),
		errors.Is(err, ErrExternalPrimary), errors.Is(err, errLoginMembership), errors.Is(err, errLoginIsolation), errors.Is(err, errLoginAuthority):
		return errcode.New(errcode.BACKUP001, err)
	default:
		return errcode.New(errcode.WORK002, err)
	}
}

type backupPreflightError struct{ error }

func (err backupPreflightError) Unwrap() error { return err.error }

// RestorePreflightAdvice returns fixed operator guidance for known preflight failures.
func RestorePreflightAdvice(err error) string {
	var preflight backupPreflightError
	if !errors.As(err, &preflight) {
		return ""
	}
	switch {
	case errors.Is(preflight, ErrExternalPrimary):
		return "대상 DB가 쓰기 가능한 PostgreSQL 18 기본 서버가 아닙니다. DBA가 복원 연결을 확인하세요."
	case errors.Is(preflight, ErrRestorePreparation):
		return "현재 로그인에 대상 DB 권한을 준비할 자격이 없습니다. DB 소유자 또는 DBA가 권한을 준비하세요."
	case errors.Is(preflight, ErrRestoreRole):
		return "복원 로그인에 codename_migrator SET 멤버십이 없습니다. DBA가 멤버십을 부여하세요."
	case errors.Is(preflight, restoreMigratorCreate):
		return "codename_migrator에 대상 DB의 CREATE 권한이 없습니다. DB 소유자 또는 DBA가 권한을 부여하세요."
	case errors.Is(preflight, restorePublicTemporary):
		return "PUBLIC에 대상 DB의 TEMP 권한이 남아 있습니다. DB 소유자 또는 DBA가 권한을 회수하세요."
	case errors.Is(preflight, restorePublicConnect):
		return "PUBLIC에 대상 DB의 CONNECT 권한이 남아 있습니다. DB 소유자 또는 DBA가 권한을 회수하세요."
	case errors.Is(preflight, restorePublicCreate):
		return "public 스키마에 허용 범위 밖의 CREATE 권한이 있습니다. DB 소유자 또는 DBA가 권한을 회수하세요."
	case errors.Is(preflight, restoreRuntimeDDL):
		return "실행 역할 또는 로그인에 대상 DB의 CREATE 또는 TEMP 권한이 있습니다. DB 소유자 또는 DBA가 권한을 회수하세요."
	case errors.Is(preflight, restoreBackupScope):
		return "codename_backup에 백업 스키마 밖의 권한이 있습니다. DB 소유자 또는 DBA가 권한을 회수하세요."
	case errors.Is(preflight, errLoginMembership):
		return "기대 로그인 또는 SET 멤버십 옵션이 다릅니다. DBA가 역할과 멤버십을 확인하세요."
	case errors.Is(preflight, errLoginIsolation):
		return "대상 DB의 CONNECT 허용 목록 또는 기존 로그인 세션이 맞지 않습니다. DB 소유자 또는 DBA가 권한과 세션을 확인하세요."
	case errors.Is(preflight, errLoginAuthority):
		return "기존 로그인 격리 확인에 DBA 자격이 필요합니다. DBA가 관리 연결을 준비하세요."
	default:
		return ""
	}
}

func rehearsalLoginCheck(ctx context.Context, conn *pgx.Conn, reader string) (func(context.Context) error, error) {
	expected, err := databaseMemberships(ctx, conn, false)
	if err != nil {
		return nil, err
	}
	writer := conn.Config().User
	if err := checkRestoreWriter(ctx, conn, writer, expected[migratorRole]); err != nil {
		return nil, err
	}
	if reader != "" && reader != expected["codename_backup"] {
		return nil, errLoginMembership
	}
	// The other cluster-wide memberships may exist, but must remain unchanged
	// and have no access to the isolated database.
	return func(ctx context.Context) error {
		if err := checkBackupTargetLoginInventory(ctx, conn, expected, writer, reader); err != nil {
			return err
		}
		if reader == "" {
			return nil
		}
		var canConnect bool
		err := conn.QueryRow(ctx, `SELECT has_database_privilege($1::name,current_database(),'CONNECT')`, reader).Scan(&canConnect)
		if err != nil {
			return databaseError("could not verify rehearsal backup reader CONNECT", err)
		}
		if !canConnect {
			return errLoginIsolation
		}
		return nil
	}, nil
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

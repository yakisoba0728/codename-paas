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
	ErrExternalPrimary    = errors.New("installation requires a writable PostgreSQL 18 server")
	ErrRestoreRole        = errors.New("DB owner or DBA must grant restore login SET membership in codename_migrator")
	ErrRestorePreparation = errors.New("database permission preparation requires the target database owner or a superuser")
	ErrRestoreACL         = errors.New("DB owner or DBA must correct the effective restore database privileges")
	ErrLoginInventory     = errors.New("provisioned database roles require the expected login inventory (--db-logins-file)")
	ErrBackupRole         = errors.New("installation administrator cannot create the BYPASSRLS backup role")
)

type restoreACLViolation string

func (reason restoreACLViolation) Error() string {
	return ErrRestoreACL.Error() + ": " + string(reason)
}
func (reason restoreACLViolation) Unwrap() error { return ErrRestoreACL }

const (
	restoreMigratorCreate  restoreACLViolation = "codename_migrator lacks CREATE on the target database"
	restorePublicTemporary restoreACLViolation = "PUBLIC can create temporary objects"
	restorePublicConnect   restoreACLViolation = "PUBLIC still has CONNECT"
	restorePublicCreate    restoreACLViolation = "CREATE is available on schema public"
	restoreRuntimeDDL      restoreACLViolation = "a runtime role or login has CREATE or TEMP on the target database"
	restoreBackupScope     restoreACLViolation = "codename_backup has privileges outside the backup schemas"
)

// CheckExternalInstallation proves the installer can create a backup role on the
// selected primary. The probe is rolled back before the connection is closed.
func CheckExternalInstallation(ctx context.Context, dsn string) error {
	return CheckExternalInstallationLogins(ctx, dsn, nil)
}

func CheckExternalInstallationLogins(ctx context.Context, dsn string, expected map[string]string) error {
	return checkExternalDatabase(ctx, dsn, func(ctx context.Context, conn *pgx.Conn) error {
		if err := probeBackupRole(ctx, conn); err != nil {
			return err
		}
		var provisioned bool
		if err := conn.QueryRow(ctx, "SELECT to_regrole('codename_migrator') IS NOT NULL").Scan(&provisioned); err != nil {
			return databaseError("could not verify database provisioning", err)
		}
		if expected == nil {
			if !provisioned {
				return nil
			}
			return ErrLoginInventory
		}
		if err := checkPreparedDatabaseConnect(ctx, conn); err != nil {
			return err
		}
		return checkDatabaseMemberships(ctx, conn, expected, false)
	})
}

func CheckExternalRestore(ctx context.Context, dsn string) error {
	return checkExternalDatabase(ctx, dsn, func(ctx context.Context, conn *pgx.Conn) error {
		if err := checkRestorePreparation(ctx, conn); err != nil {
			return err
		}
		return checkRestoreMembership(ctx, conn)
	})
}

func CheckPreparedExternalRestore(ctx context.Context, dsn string) error {
	return checkExternalDatabase(ctx, dsn, func(ctx context.Context, conn *pgx.Conn) error {
		if err := checkPreparedRestore(ctx, conn); err != nil {
			return err
		}
		return checkDatabaseMemberships(ctx, conn, nil, false)
	})
}

func checkRestorePreparation(ctx context.Context, conn *pgx.Conn) error {
	var allowed bool
	err := conn.QueryRow(ctx, `SELECT r.rolsuper OR d.datdba=r.oid FROM pg_database d
		JOIN pg_roles r ON r.rolname=session_user WHERE d.datname=current_database()`).Scan(&allowed)
	if err != nil {
		return databaseError("could not verify restore preparation authority", err)
	}
	if !allowed {
		return ErrRestorePreparation
	}
	return nil
}

func checkRestoreMembership(ctx context.Context, conn *pgx.Conn) error {
	var allowed bool
	err := conn.QueryRow(ctx, `SELECT COALESCE(pg_has_role(session_user, to_regrole('codename_migrator'), 'SET'), false)`).Scan(&allowed)
	if err != nil {
		return databaseError("restore database role check failed", err)
	}
	if !allowed {
		return ErrRestoreRole
	}
	return nil
}

func checkPreparedRestore(ctx context.Context, conn *pgx.Conn) error {
	if err := checkRestoreMembership(ctx, conn); err != nil {
		return err
	}
	var migratorCreate, publicTemporary, publicConnect, schemaCreate, runtimeDDL bool
	err := conn.QueryRow(ctx, `SELECT has_database_privilege('codename_migrator', d.oid, 'CREATE'),
		EXISTS (SELECT FROM aclexplode(COALESCE(d.datacl, acldefault('d', d.datdba)))
			WHERE grantee=0 AND privilege_type='TEMPORARY'),
		EXISTS (SELECT FROM aclexplode(COALESCE(d.datacl, acldefault('d', d.datdba)))
			WHERE grantee=0 AND privilege_type='CONNECT'),
		has_schema_privilege('codename_migrator', 'public', 'CREATE')
		OR EXISTS (SELECT FROM pg_namespace n, aclexplode(n.nspacl) a
			WHERE n.nspname='public' AND a.grantee=0 AND a.privilege_type='CREATE'),
		EXISTS (
			SELECT FROM pg_roles base
			LEFT JOIN pg_auth_members m ON m.roleid=base.oid
			WHERE base.rolname=ANY($1) AND base.rolname<>'codename_migrator'
				AND (has_database_privilege(base.oid, d.oid, 'CREATE,TEMPORARY')
					OR has_database_privilege(m.member, d.oid, 'CREATE,TEMPORARY')))
		FROM pg_database d WHERE d.datname=current_database()`, runtimeRoles[:]).Scan(
		&migratorCreate, &publicTemporary, &publicConnect, &schemaCreate, &runtimeDDL)
	if err != nil {
		return databaseError("could not verify effective restore database permissions", err)
	}
	switch {
	case !migratorCreate:
		return restoreMigratorCreate
	case publicTemporary:
		return restorePublicTemporary
	case publicConnect:
		return restorePublicConnect
	case schemaCreate:
		return restorePublicCreate
	case runtimeDDL:
		return restoreRuntimeDDL
	}
	if _, err := conn.Exec(ctx, "SET ROLE codename_migrator"); err != nil {
		return ErrRestoreRole
	}
	if _, err := conn.Exec(ctx, "RESET ROLE"); err != nil {
		return databaseError("could not reset restore role", err)
	}
	return checkBackupRestoreScope(ctx, conn)
}

// These target permissions are checked separately from the signed dump catalog.
func checkBackupRestoreScope(ctx context.Context, conn *pgx.Conn) error {
	var outside bool
	err := conn.QueryRow(ctx, `WITH backup_role AS (
		SELECT oid FROM pg_roles WHERE rolname='codename_backup'
	), outside_schemas AS (
		SELECT oid, nspname FROM pg_namespace
		WHERE nspname NOT IN ('codename','codename_queue','codename_migrations')
	), outside_relations AS (
		SELECT c.oid,c.relowner,c.relacl,n.nspname FROM pg_class c JOIN outside_schemas n ON n.oid=c.relnamespace
	), outside_acls AS (
		SELECT nspname, relowner AS owner, relacl AS acl FROM outside_relations
		UNION ALL
		SELECT c.nspname, c.relowner, a.attacl FROM pg_attribute a JOIN outside_relations c ON c.oid=a.attrelid
			WHERE a.attacl IS NOT NULL AND NOT a.attisdropped
		UNION ALL
		SELECT n.nspname, p.proowner, p.proacl FROM pg_proc p JOIN outside_schemas n ON n.oid=p.pronamespace
		UNION ALL
		SELECT n.nspname, t.typowner, t.typacl FROM pg_type t JOIN outside_schemas n ON n.oid=t.typnamespace
	)
	SELECT EXISTS (
		SELECT FROM backup_role r, outside_schemas n
		WHERE n.nspname NOT IN ('pg_catalog','information_schema')
			AND has_schema_privilege(r.oid,n.oid,'USAGE,CREATE')
	) OR EXISTS (
		SELECT FROM backup_role r, outside_acls o
		WHERE o.owner=r.oid OR EXISTS (
			SELECT FROM aclexplode(o.acl) a
			WHERE a.grantee=r.oid OR (a.grantee=0 AND o.nspname NOT IN ('pg_catalog','information_schema'))
		)
	)`).Scan(&outside)
	if err != nil {
		return databaseError("could not verify the backup role's privileges outside the dump schemas", err)
	}
	if outside {
		return restoreBackupScope
	}
	return nil
}

func checkExternalDatabase(ctx context.Context, dsn string, check func(context.Context, *pgx.Conn) error) error {
	return onExternalDatabase(ctx, dsn, 15*time.Second, check)
}

func onExternalDatabase(ctx context.Context, dsn string, timeout time.Duration, check func(context.Context, *pgx.Conn) error) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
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
	if err := checkWritableDatabase(ctx, conn); err != nil {
		return err
	}
	return check(ctx, conn)
}

func checkWritableDatabase(ctx context.Context, conn *pgx.Conn) error {
	var writable bool
	err := conn.QueryRow(ctx, `SELECT current_setting('server_version_num')::int / 10000 = 18
		AND NOT pg_is_in_recovery() AND current_setting('transaction_read_only') = 'off'`).Scan(&writable)
	if err != nil {
		return databaseError("installation database server check failed", err)
	}
	if !writable {
		return ErrExternalPrimary
	}
	return nil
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

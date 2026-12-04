package postgres

import (
	"context"
	"fmt"
	"maps"

	"github.com/jackc/pgx/v5"
)

type databaseCatalog interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}

func checkDatabaseMemberships(ctx context.Context, db databaseCatalog, expected map[string]string, retiring bool) error {
	actual, err := databaseMemberships(ctx, db, retiring)
	if err != nil {
		return err
	}
	if expected != nil && !maps.Equal(expected, actual) {
		return errLoginMembership
	}
	return nil
}

func databaseMemberships(ctx context.Context, db databaseCatalog, retiring bool) (map[string]string, error) {
	rows, err := db.Query(ctx, `
		SELECT base.rolname, coalesce(login.rolname::text, ''),
			NOT (base.rolcanlogin OR base.rolinherit OR base.rolsuper OR base.rolcreatedb OR
			     base.rolcreaterole OR base.rolreplication OR base.rolbypassrls <> (base.rolname='codename_backup'))
			AND NOT EXISTS (SELECT FROM pg_auth_members WHERE member=base.oid)
			AND (login.oid IS NULL OR (
				m.set_option AND NOT (m.inherit_option OR m.admin_option)
				AND (login.rolcanlogin OR $1::boolean) AND NOT login.rolinherit
				AND NOT (login.rolsuper OR login.rolcreatedb OR login.rolcreaterole OR login.rolreplication OR login.rolbypassrls)
				AND NOT EXISTS (SELECT FROM pg_auth_members
					WHERE (member=login.oid AND roleid<>base.oid) OR roleid=login.oid)
			))
		FROM pg_roles base
		LEFT JOIN pg_auth_members m ON m.roleid=base.oid
		LEFT JOIN pg_roles login ON login.oid=m.member
		WHERE base.rolname IN ('codename_api','codename_worker','codename_signer','codename_gateway',
			'codename_recovery','codename_backup','codename_migrator')`, retiring)
	if err != nil {
		return nil, databaseError("could not verify database memberships", err)
	}
	defer rows.Close()
	seen := make(map[string]string, len(runtimeRoles))
	for rows.Next() {
		var base, login string
		var valid bool
		if err := rows.Scan(&base, &login, &valid); err != nil {
			return nil, databaseError("could not verify database membership", err)
		}
		if !valid {
			return nil, errLoginMembership
		}
		if _, listed := seen[base]; listed {
			return nil, errLoginMembership
		}
		seen[base] = login
	}
	if err := rows.Err(); err != nil {
		return nil, databaseError("could not verify database membership inventory", err)
	}
	if len(seen) != len(runtimeRoles) {
		return nil, errLoginMembership
	}
	return seen, nil
}

func checkBackupTargetLoginInventory(ctx context.Context, conn *pgx.Conn, expected map[string]string, allowed ...string) error {
	if err := checkDatabaseMemberships(ctx, conn, expected, false); err != nil {
		return err
	}
	return checkDatabaseConnectACL(ctx, conn, allowed)
}

func checkPreparedDatabaseConnect(ctx context.Context, db databaseCatalog) error {
	var private bool
	err := db.QueryRow(ctx, `SELECT NOT EXISTS (
		SELECT FROM pg_database d, aclexplode(COALESCE(d.datacl, acldefault('d', d.datdba))) a
		WHERE d.datname=current_database() AND a.grantee=0 AND a.privilege_type='CONNECT')`).Scan(&private)
	if err != nil {
		return databaseError("could not verify PUBLIC database CONNECT", err)
	}
	if !private {
		return fmt.Errorf("%w: PUBLIC still has CONNECT", ErrRestoreACL)
	}
	return nil
}

func checkLoginConnectACL(ctx context.Context, db databaseCatalog, expected map[string]string) error {
	names := make([]string, 0, len(expected))
	for _, login := range expected {
		names = append(names, login)
	}
	return checkDatabaseConnectACL(ctx, db, names)
}

func checkDatabaseConnectACL(ctx context.Context, db databaseCatalog, names []string) error {
	if err := checkPreparedDatabaseConnect(ctx, db); err != nil {
		return err
	}
	var permitted bool
	err := db.QueryRow(ctx, `SELECT NOT EXISTS (
		SELECT FROM pg_database d
		CROSS JOIN LATERAL aclexplode(COALESCE(d.datacl, acldefault('d', d.datdba))) a
		JOIN pg_roles r ON r.oid=a.grantee
		WHERE d.datname=current_database() AND a.privilege_type='CONNECT'
			AND NOT r.rolsuper AND r.rolname<>ALL($1::text[])
	)`, names).Scan(&permitted)
	if err != nil {
		return databaseError("could not verify database CONNECT inventory", err)
	}
	if !permitted {
		return errLoginIsolation
	}
	return nil
}

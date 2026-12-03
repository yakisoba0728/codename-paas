package postgres

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

type databaseCatalog interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}

func checkDatabaseMemberships(ctx context.Context, db databaseCatalog, expected map[string]string) error {
	rows, err := db.Query(ctx, `
		SELECT base.rolname, coalesce(login.rolname::text, ''),
			NOT (base.rolcanlogin OR base.rolinherit OR base.rolsuper OR base.rolcreatedb OR
			     base.rolcreaterole OR base.rolreplication OR base.rolbypassrls <> (base.rolname='codename_backup'))
			AND NOT EXISTS (SELECT FROM pg_auth_members WHERE member=base.oid)
			AND (login.oid IS NULL OR (
				m.set_option AND NOT (m.inherit_option OR m.admin_option)
				AND login.rolcanlogin AND NOT login.rolinherit
				AND (base.rolname='codename_migrator' OR (
					NOT (login.rolsuper OR login.rolcreatedb OR login.rolcreaterole OR login.rolreplication OR login.rolbypassrls)
					AND NOT EXISTS (SELECT FROM pg_auth_members
						WHERE (member=login.oid AND roleid<>base.oid) OR roleid=login.oid)
				))
			))
		FROM pg_roles base
		LEFT JOIN pg_auth_members m ON m.roleid=base.oid
		LEFT JOIN pg_roles login ON login.oid=m.member
		WHERE base.rolname IN ('codename_api','codename_worker','codename_signer','codename_gateway',
			'codename_recovery','codename_backup','codename_migrator')`)
	if err != nil {
		return databaseError("could not verify database memberships", err)
	}
	defer rows.Close()
	seen := make(map[string]bool, len(runtimeRoles)+1)
	for rows.Next() {
		var base, login string
		var valid bool
		if err := rows.Scan(&base, &login, &valid); err != nil {
			return databaseError("could not verify database membership", err)
		}
		if !valid {
			return errLoginMembership
		}
		if base != "codename_migrator" && (seen[base] || (expected != nil && expected[base] != login)) {
			return errLoginMembership
		}
		seen[base] = true
	}
	if err := rows.Err(); err != nil {
		return databaseError("could not verify database membership inventory", err)
	}
	if len(seen) != len(runtimeRoles)+1 {
		return errLoginMembership
	}
	return nil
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

func checkLoginConnectACL(ctx context.Context, db databaseCatalog, logins []LoginReplacement) error {
	if err := checkPreparedDatabaseConnect(ctx, db); err != nil {
		return err
	}
	names := make([]string, 0, len(logins))
	for _, login := range logins {
		names = append(names, login.Login)
	}
	var permitted bool
	err := db.QueryRow(ctx, `SELECT NOT EXISTS (
		SELECT FROM pg_database d
		CROSS JOIN LATERAL aclexplode(COALESCE(d.datacl, acldefault('d', d.datdba))) a
		JOIN pg_roles r ON r.oid=a.grantee
		WHERE d.datname=current_database() AND a.privilege_type='CONNECT' AND r.oid<>d.datdba
			AND NOT r.rolsuper AND r.rolname<>ALL($1::text[])
			AND NOT pg_has_role(r.oid, 'codename_migrator', 'SET')
	)`, names).Scan(&permitted)
	if err != nil {
		return databaseError("could not verify database CONNECT inventory", err)
	}
	if !permitted {
		return errLoginIsolation
	}
	return nil
}

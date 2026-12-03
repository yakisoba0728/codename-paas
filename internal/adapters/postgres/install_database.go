package postgres

import (
	"context"
	"errors"
	"strings"

	"github.com/codename-dev/codename/db"
	"github.com/jackc/pgx/v5"
)

var errInstallDatabase = errors.New("database preparation requires an empty dedicated database or its original installation logins")

// PrepareInstallationDatabase sets up the database and its SET-only logins
// before the migrator connects. A repeated call verifies the same inventory.
func PrepareInstallationDatabase(ctx context.Context, dsn string, logins []LoginReplacement) error {
	if err := validateLoginReplacement(logins); err != nil {
		return err
	}
	for _, login := range logins {
		if login.Previous != "" {
			return errInstallDatabase
		}
	}
	return checkExternalDatabase(ctx, dsn, func(ctx context.Context, conn *pgx.Conn) error {
		if err := checkRestorePreparation(ctx, conn); err != nil {
			return err
		}
		if err := waitDatabaseLock(ctx, conn, "database preparation", databaseLoginLock); err != nil {
			return err
		}
		database := pgx.Identifier{conn.Config().Database}.Sanitize()
		return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			return prepareInstallationRoles(ctx, tx, database, logins)
		})
	})
}

func prepareInstallationRoles(ctx context.Context, tx pgx.Tx, database string, logins []LoginReplacement) error {
	next := loginInventory(logins, true)
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_roles WHERE rolname=$1)`, next[migratorRole]).Scan(&exists); err != nil {
		return databaseError("could not inspect installation logins", err)
	}
	if exists {
		if err := checkDatabaseMemberships(ctx, tx, next, false); err != nil {
			return err
		}
		return checkLoginConnectACL(ctx, tx, next)
	}
	if err := checkEmptyInstallationDatabase(ctx, tx); err != nil {
		return err
	}
	_, grants, ok := strings.Cut(db.InstallDatabaseAccess, "\nBEGIN;\n")
	grants, _, complete := strings.Cut(grants, "\nCOMMIT;")
	if !ok || !complete {
		return errInstallDatabase
	}
	grants = strings.ReplaceAll(grants, `:"DBNAME"`, database)
	if _, err := tx.Exec(ctx, db.InstallRoles+grants+db.InstallSchemas); err != nil {
		return databaseError("could not prepare PostgreSQL roles and schema ownership", err)
	}
	if err := checkDatabaseMemberships(ctx, tx, loginInventory(logins, false), false); err != nil {
		return err
	}
	return publishDatabaseLogins(ctx, tx, database, logins)
}

func checkEmptyInstallationDatabase(ctx context.Context, tx pgx.Tx) error {
	var occupied bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT FROM pg_namespace WHERE nspname NOT IN ('public','information_schema') AND nspname !~ '^pg_'
		UNION ALL
		SELECT FROM pg_class WHERE relnamespace='public'::regnamespace
	)`).Scan(&occupied)
	if err != nil {
		return databaseError("could not verify a dedicated installation database", err)
	}
	if occupied {
		return errInstallDatabase
	}
	return nil
}

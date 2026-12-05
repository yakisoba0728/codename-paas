package postgres

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/ports"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Role identifies the fixed base role used by a dedicated login.
type Role string

const (
	API      Role = "codename_api"
	Worker   Role = "codename_worker"
	Gateway  Role = "codename_gateway"
	Signer   Role = "codename_signer"
	Recovery Role = "codename_recovery"
	// Migrator is the installation migration executor's role.
	Migrator Role = "codename_migrator"
)

var (
	ErrPoolConfiguration = errors.New("invalid postgres pool configuration")
	ErrRoleConnection    = errors.New("postgres role connection could not be established")
)

// Store is bound to one runtime database login and base role for its lifetime.
type Store struct {
	pool           *pgxpool.Pool
	role           Role
	installation   ports.ID
	leaseTTL       time.Duration
	rolloutEnqueue func(context.Context, pgx.Tx, ports.DispatchNotice) error
	heldQuarantine ports.IdentityQuarantineChecker
}

// Open verifies a dedicated PostgreSQL 18 login before returning a role-bound pool.
func Open(ctx context.Context, dsn string, role Role, maxConns int32) (*Store, error) {
	return open(ctx, dsn, role, maxConns, ports.ID{}, 0)
}

func open(ctx context.Context, dsn string, role Role, maxConns int32, installation ports.ID, leaseTTL time.Duration) (*Store, error) {
	if !role.valid() || maxConns < 1 || strings.TrimSpace(dsn) == "" {
		return nil, ErrPoolConfiguration
	}
	config, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, ErrPoolConfiguration
	}
	config.MinConns = 0
	config.MinIdleConns = 0
	config.MaxConns = maxConns
	// Drop caller-controlled startup options, including inherited role and app.* settings.
	settings := map[string]string{"search_path": "pg_catalog,codename,pg_temp"}
	if role == API {
		settings["statement_timeout"] = "3s"
		settings["lock_timeout"] = "1s"
		settings["idle_in_transaction_session_timeout"] = "15s"
	}
	if role == Migrator {
		settings["lock_timeout"] = ports.MigrationLockTimeout
	}
	queueInstallation := ""
	if installation != (ports.ID{}) {
		queueInstallation = installation.String()
		settings["app.queue_installation_id"] = queueInstallation
	}
	config.ConnConfig.RuntimeParams = settings
	names := make([]string, 0, len(settings)+len(scopeSettings))
	values := make([]string, 0, cap(names))
	for name, value := range settings {
		names, values = append(names, name), append(values, value)
	}
	for _, name := range scopeSettings {
		names, values = append(names, name), append(values, "")
	}
	if queueInstallation == "" {
		names, values = append(names, "app.queue_installation_id"), append(values, "")
	}
	config.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		if err := connectRole(ctx, conn, role); err != nil {
			return err
		}
		if !cleanSession(ctx, conn, role, names, values) {
			return ErrRoleConnection
		}
		return nil
	}
	config.AfterRelease = func(conn *pgx.Conn) bool {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		return cleanSession(ctx, conn, role, names, values)
	}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, ErrPoolConfiguration
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.Join(ErrRoleConnection, databaseError("could not ping postgres", err))
	}
	return &Store{pool: pool, role: role, installation: installation, leaseTTL: leaseTTL}, nil
}

// Close waits for outstanding transactions and closes their pool.
func (store *Store) Close() {
	store.pool.Close()
}

func (role Role) valid() bool {
	switch role {
	case API, Worker, Gateway, Signer, Recovery, Migrator:
		return true
	default:
		return false
	}
}

const roleConnectionCheck = `
SELECT current_setting('server_version_num')::int / 10000 = 18
    AND NOT pg_is_in_recovery()
    AND session_user = current_user
    AND NOT (login.rolinherit OR login.rolsuper OR login.rolbypassrls
             OR login.rolcreatedb OR login.rolcreaterole OR login.rolreplication)
    AND NOT (base.rolcanlogin OR base.rolinherit OR base.rolsuper OR base.rolbypassrls
             OR base.rolcreatedb OR base.rolcreaterole OR base.rolreplication)
    AND NOT EXISTS (
        SELECT FROM pg_auth_members AS other
        WHERE (other.member = login.oid AND other.roleid <> base.oid) OR other.member = base.oid
    )
FROM pg_roles AS login
JOIN pg_auth_members AS membership ON membership.member = login.oid
JOIN pg_roles AS base ON base.oid = membership.roleid
WHERE login.rolname = session_user AND login.rolcanlogin AND base.rolname = $1
    AND membership.set_option AND NOT (membership.inherit_option OR membership.admin_option)
`

func connectRole(ctx context.Context, conn *pgx.Conn, role Role) error {
	var valid bool
	if err := conn.QueryRow(ctx, roleConnectionCheck, string(role)).Scan(&valid); err != nil {
		return databaseError(ErrRoleConnection.Error(), err)
	}
	if !valid {
		return ErrRoleConnection
	}
	if _, err := conn.Exec(ctx, "SET ROLE "+pgx.Identifier{string(role)}.Sanitize()); err != nil {
		return databaseError(ErrRoleConnection.Error(), err)
	}
	return nil
}

// Scope settings are transaction-local. PostgreSQL can leave an empty placeholder
// after their first use, which is equivalent to an unset scope.
var scopeSettings = [...]string{
	"app.account_name", "app.challenge_id", "app.installation_id", "app.lookup_id",
	"app.lookup_enrollment", "app.lookup_mac", "app.org_id", "app.session_id", "app.stage_plan_id", "app.subject_id",
	"app.user_delete_review",
}

func cleanSession(ctx context.Context, conn *pgx.Conn, role Role, names, values []string) bool {
	const check = `
SELECT current_user = $1 AND session_user = $2 AND NOT EXISTS (
    SELECT FROM ROWS FROM (pg_catalog.unnest($3::text[]), pg_catalog.unnest($4::text[])) AS settings(name, value)
    WHERE coalesce(pg_catalog.current_setting(name, true), '') <> value
)`
	var clean bool
	err := conn.QueryRow(ctx, check, string(role), conn.Config().User, names, values).Scan(&clean)
	return err == nil && clean
}

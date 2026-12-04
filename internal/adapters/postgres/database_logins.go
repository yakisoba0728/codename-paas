package postgres

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/codename-dev/codename/internal/domain/recovery"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/jackc/pgx/v5"
)

const databaseLoginLock = "SELECT pg_try_advisory_lock(hashtextextended('codename.database-logins', 0))"

var (
	errLoginAuthority  = errors.New("database login replacement requires the DBA's superuser connection to the target")
	errLoginMembership = errors.New("DB owner or DBA must correct Codename database roles and their SET-only memberships")
	errLoginIsolation  = errors.New("DB owner or DBA must revoke current CP login CONNECT and close existing sessions before restoring")
	loginName          = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)
	loginPassword      = regexp.MustCompile(`^[A-Za-z0-9]{24,128}$`)
)

const migratorRole = "codename_migrator"

var runtimeRoles = [...]Role{API, Worker, Signer, Gateway, Recovery, "codename_backup", migratorRole}

type LoginReplacement struct {
	Base, Previous, Login, Password string
}

// CheckRestoreLoginIsolation checks the configured login inventory before importing data.
func CheckRestoreLoginIsolation(ctx context.Context, dsn string, logins []LoginReplacement) error {
	return checkRestoreLoginIsolation(ctx, dsn, logins, "", 0)
}

func checkRestoreLoginIsolation(ctx context.Context, dsn string, logins []LoginReplacement, writer string, writerPID uint32) error {
	if err := validateLoginReplacement(logins); err != nil {
		return err
	}
	return checkExternalDatabase(ctx, dsn, func(ctx context.Context, conn *pgx.Conn) error {
		if err := requireLoginAuthority(ctx, conn); err != nil {
			return err
		}
		previous := loginInventory(logins, false)
		if err := checkBackupTargetLoginInventory(ctx, conn, previous, writer); err != nil {
			return err
		}
		if err := checkRestoreWriter(ctx, conn, writer, previous[migratorRole]); err != nil {
			return err
		}
		for _, login := range logins {
			if login.Previous == "" {
				continue
			}
			if err := checkPreviousRestoreLogin(ctx, conn, login, writer, writerPID); err != nil {
				return err
			}
		}
		return nil
	})
}

func checkRestoreWriter(ctx context.Context, conn *pgx.Conn, writer, previousMigrator string) error {
	if writer == "" || writer == previousMigrator {
		return nil
	}
	var superuser bool
	if err := conn.QueryRow(ctx, "SELECT rolsuper FROM pg_roles WHERE rolname=$1", writer).Scan(&superuser); err != nil {
		return databaseError("could not verify restore login identity", err)
	}
	if !superuser {
		return errLoginMembership
	}
	return nil
}

func checkPreviousRestoreLogin(ctx context.Context, conn *pgx.Conn, login LoginReplacement, writer string, writerPID uint32) error {
	var exposed bool
	writerLogin := login.Base == migratorRole && login.Previous == writer
	err := conn.QueryRow(ctx, `SELECT (NOT $2::boolean AND has_database_privilege($1, current_database(), 'CONNECT'))
		OR EXISTS (SELECT FROM pg_stat_activity WHERE usename=$1 AND datname=current_database() AND pid<>$3::bigint)`,
		login.Previous, writerLogin, int64(writerPID)).Scan(&exposed)
	if err != nil {
		return databaseError("could not verify restore login isolation", err)
	}
	if exposed {
		return errLoginIsolation
	}
	return nil
}

func RotateRestoredLogins(ctx context.Context, dsn string, installation work.ID, floor work.Generation, logins []LoginReplacement) error {
	var state recovery.State
	authorize := func(ctx context.Context, tx pgx.Tx) error {
		var err error
		state, err = importedArchiveState(ctx, tx, installation, floor)
		if errors.Is(err, pgx.ErrNoRows) {
			return restoreEvidenceMismatch("restored installation is missing")
		}
		return err
	}
	return rotateDatabaseLogins(ctx, dsn, installation, logins, authorize, func(ctx context.Context, tx pgx.Tx) error {
		return initializeRecovery(ctx, tx, state, true)
	})
}

func RotateLockedLogins(ctx context.Context, dsn string, installation work.ID, logins []LoginReplacement) error {
	return rotateDatabaseLogins(ctx, dsn, installation, logins, func(ctx context.Context, tx pgx.Tx) error {
		var locked bool
		err := tx.QueryRow(ctx, `SELECT restore_locked OR issuance_locked FROM installations WHERE id=$1`,
			postgresID(installation)).Scan(&locked)
		if err != nil {
			return databaseError("could not verify recovery lock", err)
		}
		if !locked {
			return recovery.ErrRestore
		}
		return nil
	}, nil)
}

type loginRotationStep func(context.Context, pgx.Tx) error

func rotateDatabaseLogins(ctx context.Context, dsn string, installation work.ID, logins []LoginReplacement, authorize, apply loginRotationStep) error {
	if installation == (work.ID{}) {
		return recovery.ErrRestore
	}
	if err := validateLoginReplacement(logins); err != nil {
		return err
	}
	return checkExternalDatabase(ctx, dsn, func(ctx context.Context, conn *pgx.Conn) error {
		if err := requireLoginAuthority(ctx, conn); err != nil {
			return err
		}
		return withoutPreviousLoginBlockers(ctx, dsn, conn, logins, func() error {
			if err := disablePreviousDatabaseLogins(ctx, conn, installation, logins, authorize); err != nil {
				return err
			}
			if err := endRetiredDatabaseSessions(ctx, conn, logins); err != nil {
				return err
			}
			if err := waitDatabaseLock(ctx, conn, "database login rotation", databaseLoginLock); err != nil {
				return err
			}
			return replaceDatabaseLogins(ctx, conn, installation, logins, authorize, apply)
		})
	})
}

// withoutPreviousLoginBlockers runs the rotation on conn while a second connection ends every
// previous-login session that blocks it. The previous logins can connect until NOLOGIN commits,
// so the rotation keeps its place in the lock queue instead of retrying behind them.
func withoutPreviousLoginBlockers(ctx context.Context, dsn string, conn *pgx.Conn, logins []LoginReplacement, rotate func() error) error {
	previous := make([]string, 0, len(logins))
	for _, login := range logins {
		previous = append(previous, login.Previous)
	}
	return checkExternalDatabase(ctx, dsn, func(ctx context.Context, guard *pgx.Conn) error {
		rotation, done := conn.PgConn().PID(), make(chan error, 1)
		go func() { done <- rotate() }()
		ticker := time.NewTicker(25 * time.Millisecond)
		defer ticker.Stop()
		var other string
		for {
			select {
			case err := <-done:
				if err != nil && ctx.Err() != nil && other != "" {
					return fmt.Errorf("%w: blocked by %s", err, other)
				}
				return err
			case <-ticker.C:
				if blocker, err := endPreviousLoginBlockers(ctx, guard, rotation, previous); err == nil {
					other = blocker
				}
			}
		}
	})
}

// endPreviousLoginBlockers returns a blocking session that is not a previous login's to end.
func endPreviousLoginBlockers(ctx context.Context, guard *pgx.Conn, rotation uint32, previous []string) (string, error) {
	rows, err := guard.Query(ctx, `SELECT a.pid, coalesce(a.usename::text, a.backend_type),
			CASE WHEN a.usename=ANY($2::name[]) THEN pg_terminate_backend(a.pid) ELSE false END
		FROM pg_stat_activity a WHERE a.pid=ANY(pg_blocking_pids($1))`, int64(rotation), previous)
	if err != nil {
		return "", err
	}
	var other, login string
	var pid int64
	var ended bool
	_, err = pgx.ForEachRow(rows, []any{&pid, &login, &ended}, func() error {
		if !ended {
			other = fmt.Sprintf("session %d of login %q", pid, login)
		}
		return nil
	})
	return other, err
}

func disablePreviousDatabaseLogins(ctx context.Context, conn *pgx.Conn, installation work.ID, logins []LoginReplacement, authorize loginRotationStep) error {
	return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		// A previous login may change its own role row. Holding the catalog makes such a change
		// wait behind NOLOGIN instead of failing it when the other transaction commits first.
		if _, err := tx.Exec(ctx, "LOCK TABLE pg_catalog.pg_authid IN SHARE ROW EXCLUSIVE MODE"); err != nil {
			return databaseError("could not lock the database role catalog", err)
		}
		previous := loginInventory(logins, false)
		if err := checkDatabaseMemberships(ctx, tx, previous, true); err != nil {
			return err
		}
		if err := checkLoginConnectACL(ctx, tx, previous); err != nil {
			return err
		}
		if err := checkAvailableReplacementLogins(ctx, tx, logins); err != nil {
			return err
		}
		if err := useLoginRecoveryRole(ctx, tx, installation); err != nil {
			return err
		}
		if err := authorize(ctx, tx); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "RESET ROLE"); err != nil {
			return databaseError("could not reset the database recovery role", err)
		}
		return disableLoginAccounts(ctx, tx, previous)
	})
}

func disableLoginAccounts(ctx context.Context, tx pgx.Tx, previous map[string]string) error {
	names := make([]string, 0, len(previous))
	for _, name := range previous {
		if name != "" {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	for _, name := range names {
		if _, err := tx.Exec(ctx, "ALTER ROLE "+pgx.Identifier{name}.Sanitize()+" NOLOGIN"); err != nil {
			return databaseError("could not disable the previous database login", err)
		}
	}
	return nil
}

func checkAvailableReplacementLogins(ctx context.Context, db databaseCatalog, logins []LoginReplacement) error {
	names := make([]string, 0, len(logins))
	for _, login := range logins {
		names = append(names, login.Login)
	}
	var exists bool
	err := db.QueryRow(ctx, "SELECT EXISTS (SELECT FROM pg_roles WHERE rolname=ANY($1::text[]))", names).Scan(&exists)
	if err != nil {
		return databaseError("could not check replacement database login names", err)
	}
	if exists {
		return fmt.Errorf("%w: replacement login already exists", errLoginMembership)
	}
	return nil
}

func useLoginRecoveryRole(ctx context.Context, tx pgx.Tx, installation work.ID) error {
	if _, err := tx.Exec(ctx, "SET LOCAL ROLE codename_recovery; SET LOCAL search_path=pg_catalog,codename,pg_temp"); err != nil {
		return databaseError("could not assume the database recovery role", err)
	}
	return databaseError("could not bind recovery installation", sqlgen.New(tx).BindInstallation(ctx, postgresID(installation)))
}

func waitDatabaseLock(ctx context.Context, db databaseCatalog, purpose, query string, args ...any) error {
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		var acquired bool
		if err := db.QueryRow(ctx, query, args...).Scan(&acquired); err != nil {
			return fmt.Errorf("could not acquire %s lock: %w", purpose, err)
		}
		if acquired {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("timed out waiting for %s lock: %w", purpose, ctx.Err())
		case <-ticker.C:
		}
	}
}

func requireLoginAuthority(ctx context.Context, conn *pgx.Conn) error {
	var superuser bool
	err := conn.QueryRow(ctx, "SELECT rolsuper FROM pg_roles WHERE rolname=session_user AND current_user=session_user").Scan(&superuser)
	if err != nil || !superuser {
		return errLoginAuthority
	}
	return nil
}

func replaceDatabaseLogins(ctx context.Context, conn *pgx.Conn, installation work.ID, logins []LoginReplacement, authorize, apply loginRotationStep) error {
	db := pgx.Identifier{conn.Config().Database}.Sanitize()
	return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		if err := checkDatabaseMemberships(ctx, tx, loginInventory(logins, false), true); err != nil {
			return err
		}
		if err := commitRotationBoundary(ctx, tx, installation, authorize, apply); err != nil {
			return err
		}
		return publishDatabaseLogins(ctx, tx, db, logins)
	})
}

func commitRotationBoundary(ctx context.Context, tx pgx.Tx, installation work.ID, authorize, apply loginRotationStep) error {
	if err := useLoginRecoveryRole(ctx, tx, installation); err != nil {
		return err
	}
	if err := lockInstallationTrust(ctx, tx, installation); err != nil {
		return err
	}
	if err := authorize(ctx, tx); err != nil {
		return err
	}
	if apply != nil {
		return apply(ctx, tx)
	}
	return nil
}

func publishDatabaseLogins(ctx context.Context, tx pgx.Tx, db string, logins []LoginReplacement) error {
	if _, err := tx.Exec(ctx, "RESET ROLE; REVOKE CONNECT ON DATABASE "+db+" FROM PUBLIC"); err != nil {
		return databaseError("could not revoke PUBLIC database CONNECT", err)
	}
	for _, login := range logins {
		if err := replaceDatabaseRole(ctx, tx, db, login); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "GRANT CONNECT ON DATABASE "+db+" TO "+pgx.Identifier{login.Login}.Sanitize()); err != nil {
			return databaseError("could not grant CONNECT to the staged database login", err)
		}
	}
	next := loginInventory(logins, true)
	if err := checkDatabaseMemberships(ctx, tx, next, false); err != nil {
		return err
	}
	return checkLoginConnectACL(ctx, tx, next)
}

func endRetiredDatabaseSessions(ctx context.Context, conn *pgx.Conn, logins []LoginReplacement) error {
	// NOLOGIN is committed before ending old sessions. Any session already in
	// SET ROLE can otherwise keep using that role after membership is revoked.
	for _, login := range logins {
		if login.Previous == "" {
			continue
		}
		var terminated bool
		err := conn.QueryRow(ctx, `SELECT coalesce(bool_and(pg_terminate_backend(pid, 3000)), true)
			FROM pg_stat_activity WHERE usename=$1 AND backend_type='client backend'`, login.Previous).Scan(&terminated)
		if err != nil {
			return fmt.Errorf("could not end sessions for retired database login %q: %w", login.Previous, err)
		}
		if !terminated {
			return fmt.Errorf("DBA must end remaining sessions for retired database login %q", login.Previous)
		}
	}
	return nil
}

func replaceDatabaseRole(ctx context.Context, tx pgx.Tx, db string, login LoginReplacement) error {
	base, next := pgx.Identifier{login.Base}.Sanitize(), pgx.Identifier{login.Login}.Sanitize()
	if login.Previous != "" {
		prior := pgx.Identifier{login.Previous}.Sanitize()
		if _, err := tx.Exec(ctx, "ALTER ROLE "+prior+" NOLOGIN PASSWORD NULL; REVOKE "+base+" FROM "+prior+
			"; REVOKE CONNECT ON DATABASE "+db+" FROM "+prior); err != nil {
			return databaseError("could not retire the previous database login", err)
		}
	}
	verifier, err := scramVerifier(login.Password)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, "CREATE ROLE "+next+" LOGIN NOINHERIT PASSWORD '"+verifier+"'; GRANT "+base+" TO "+next+
		" WITH INHERIT FALSE, SET TRUE, ADMIN FALSE")
	return databaseError("could not create the replacement database login", err)
}

func scramVerifier(password string) (string, error) {
	const iterations = 4096
	salt := make([]byte, 16)
	rand.Read(salt)
	salted, err := pbkdf2.Key(sha256.New, password, salt, iterations, sha256.Size)
	if err != nil {
		return "", err
	}
	defer clear(salted)
	client := sha256.Sum256(scramKey(salted, "Client Key"))
	server := scramKey(salted, "Server Key")
	defer clear(server)
	base64 := base64.StdEncoding.EncodeToString
	return fmt.Sprintf("SCRAM-SHA-256$%d:%s$%s:%s", iterations, base64(salt), base64(client[:]), base64(server)), nil
}

func scramKey(salted []byte, label string) []byte {
	mac := hmac.New(sha256.New, salted)
	_, _ = mac.Write([]byte(label))
	return mac.Sum(nil)
}

func validateLoginReplacement(logins []LoginReplacement) error {
	prior := loginInventory(logins, false)
	if len(logins) != len(runtimeRoles) || len(prior) != len(runtimeRoles) {
		return errLoginMembership
	}
	names := make(map[string]bool, len(logins)*2)
	for _, role := range runtimeRoles {
		if _, ok := prior[string(role)]; !ok {
			return errLoginMembership
		}
	}
	for _, login := range logins {
		if !loginName.MatchString(login.Login) || !loginPassword.MatchString(login.Password) || names[login.Login] {
			return errLoginMembership
		}
		names[login.Login] = true
		if login.Previous != "" {
			if len(login.Previous) > 63 || !utf8.ValidString(login.Previous) || strings.ContainsRune(login.Previous, 0) || names[login.Previous] {
				return errLoginMembership
			}
			names[login.Previous] = true
		}
	}
	return nil
}

func loginInventory(logins []LoginReplacement, replacement bool) map[string]string {
	names := make(map[string]string, len(logins))
	for _, login := range logins {
		names[login.Base] = login.Previous
		if replacement {
			names[login.Base] = login.Login
		}
	}
	return names
}

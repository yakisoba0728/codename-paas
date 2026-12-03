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
	"strings"
	"unicode/utf8"

	"github.com/codename-dev/codename/internal/domain/recovery"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/jackc/pgx/v5"
)

const databaseLoginLock = "SELECT pg_advisory_lock(hashtextextended('codename.database-logins', 0))"

var (
	errLoginAuthority  = errors.New("database login replacement requires the DBA's superuser connection to the target")
	errLoginMembership = errors.New("DB owner or DBA must correct Codename database roles and their SET-only memberships")
	errLoginIsolation  = errors.New("DB owner or DBA must revoke current CP login CONNECT and close existing sessions before restoring")
	loginName          = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)
	loginPassword      = regexp.MustCompile(`^[A-Za-z0-9]{24,128}$`)
)

var runtimeRoles = [...]Role{API, Worker, Signer, Gateway, Recovery, "codename_backup"}

type LoginReplacement struct {
	Base, Previous, Login, Password string
}

// CheckRestoreLoginIsolation checks the configured login inventory before importing data.
func CheckRestoreLoginIsolation(ctx context.Context, dsn string, logins []LoginReplacement) error {
	if err := validateLoginReplacement(logins); err != nil {
		return err
	}
	return checkExternalDatabase(ctx, dsn, func(ctx context.Context, conn *pgx.Conn) error {
		if err := requireLoginAuthority(ctx, conn); err != nil {
			return err
		}
		if err := checkDatabaseMemberships(ctx, conn, loginInventory(logins, false)); err != nil {
			return err
		}
		for _, login := range logins {
			if login.Previous == "" {
				continue
			}
			var exposed bool
			err := conn.QueryRow(ctx, `SELECT has_database_privilege($1, current_database(), 'CONNECT')
				OR EXISTS (SELECT FROM pg_stat_activity WHERE usename=$1 AND datname=current_database())`,
				login.Previous).Scan(&exposed)
			if err != nil {
				return databaseError("could not verify restore login isolation", err)
			}
			if exposed {
				return errLoginIsolation
			}
		}
		return nil
	})
}

func RotateRestoredLogins(ctx context.Context, dsn string, installation work.ID, floor work.Generation, logins []LoginReplacement) error {
	return rotateDatabaseLogins(ctx, dsn, installation, logins, func(ctx context.Context, tx pgx.Tx) error {
		return lockImportedArchive(ctx, tx, installation, floor)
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
	})
}

func rotateDatabaseLogins(ctx context.Context, dsn string, installation work.ID, logins []LoginReplacement, lock func(context.Context, pgx.Tx) error) error {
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
		if _, err := conn.Exec(ctx, databaseLoginLock); err != nil {
			return databaseError("could not serialize database login replacement", err)
		}
		return replaceDatabaseLogins(ctx, conn, installation, logins, lock)
	})
}

func requireLoginAuthority(ctx context.Context, conn *pgx.Conn) error {
	var superuser bool
	err := conn.QueryRow(ctx, "SELECT rolsuper FROM pg_roles WHERE rolname=session_user AND current_user=session_user").Scan(&superuser)
	if err != nil || !superuser {
		return errLoginAuthority
	}
	return nil
}

func replaceDatabaseLogins(ctx context.Context, conn *pgx.Conn, installation work.ID, logins []LoginReplacement, lock func(context.Context, pgx.Tx) error) error {
	db := pgx.Identifier{conn.Config().Database}.Sanitize()
	if err := pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		return stageDatabaseLogins(ctx, tx, db, installation, logins, lock)
	}); err != nil {
		return err
	}
	if err := endRetiredDatabaseSessions(ctx, conn, logins); err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		if err := checkLoginConnectACL(ctx, tx, logins); err != nil {
			return err
		}
		for _, login := range logins {
			if _, err := tx.Exec(ctx, "GRANT CONNECT ON DATABASE "+db+" TO "+pgx.Identifier{login.Login}.Sanitize()); err != nil {
				return databaseError("could not grant CONNECT to the staged database login", err)
			}
		}
		return checkDatabaseMemberships(ctx, tx, loginInventory(logins, true))
	})
}
func stageDatabaseLogins(ctx context.Context, tx pgx.Tx, db string, installation work.ID, logins []LoginReplacement,
	lock func(context.Context, pgx.Tx) error,
) error {
	if err := checkDatabaseMemberships(ctx, tx, loginInventory(logins, false)); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "SET LOCAL ROLE codename_recovery; SET LOCAL search_path=pg_catalog,codename,pg_temp"); err != nil {
		return databaseError("could not assume the database recovery role", err)
	}
	if err := bindRecoveryTransaction(ctx, tx, installation); err != nil {
		return err
	}
	if err := lock(ctx, tx); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "RESET ROLE; REVOKE CONNECT ON DATABASE "+db+" FROM PUBLIC"); err != nil {
		return databaseError("could not revoke PUBLIC database CONNECT", err)
	}
	for _, login := range logins {
		if err := replaceDatabaseRole(ctx, tx, db, login); err != nil {
			return err
		}
	}
	if err := checkDatabaseMemberships(ctx, tx, loginInventory(logins, true)); err != nil {
		return err
	}
	return checkLoginConnectACL(ctx, tx, logins)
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
		if err != nil || !terminated {
			return errors.New("DBA must end remaining sessions for the retired logins before granting CONNECT to the staged logins")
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

func bindRecoveryTransaction(ctx context.Context, tx pgx.Tx, installation work.ID) error {
	if err := sqlgen.New(tx).BindInstallation(ctx, postgresID(installation)); err != nil {
		return databaseError("could not bind recovery installation", err)
	}
	return lockInstallationTrust(ctx, tx, installation)
}

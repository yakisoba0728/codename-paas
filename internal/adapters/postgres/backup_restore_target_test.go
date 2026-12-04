package postgres

import (
	"context"
	"crypto/rand"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/jackc/pgx/v5"
)

func TestBackupRehearsalRequiresAnEmptyExclusiveTarget(t *testing.T) {
	ctx := t.Context()
	dsn, err := url.Parse(fixtureDSN(t, "test_admin"))
	requireOK(t, err)
	admin, err := pgx.Connect(ctx, dsn.String())
	requireOK(t, err)
	t.Cleanup(func() { requireOK(t, admin.Close(context.WithoutCancel(ctx))) })

	targetName := "rehearsal_" + strings.ToLower(rand.Text())
	targetSQL := pgx.Identifier{targetName}.Sanitize()
	_, err = admin.Exec(ctx, "CREATE DATABASE "+targetSQL+" TEMPLATE template0")
	requireOK(t, err)
	t.Cleanup(func() {
		// DROP DATABASE can wait for a forced PostgreSQL checkpoint.
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
		defer cancel()
		_, err := admin.Exec(cleanup, "DROP DATABASE "+targetSQL)
		requireOK(t, err)
	})
	dsn.Path = "/" + targetName
	targetWithPassword := dsn.String()
	prepared, err := pgx.Connect(ctx, targetWithPassword)
	requireOK(t, err)
	_, err = prepared.Exec(ctx, "REVOKE CONNECT, TEMP ON DATABASE "+targetSQL+" FROM PUBLIC; "+
		"REVOKE ALL ON SCHEMA public FROM PUBLIC; GRANT CREATE ON DATABASE "+targetSQL+" TO codename_migrator")
	requireOK(t, errors.Join(err, prepared.Close(ctx)))
	password, _ := dsn.User.Password()
	login := dsn.User.Username()
	dsn.User = url.User(login)
	passfile := filepath.Join(t.TempDir(), "pgpass")
	entry := strings.Join([]string{dsn.Hostname(), dsn.Port(), targetName, login, password}, ":")
	requireOK(t, os.WriteFile(passfile, []byte(entry+"\n"), 0o600))
	target := dsn.String()

	reject := func(context.Context) error {
		t.Error("restore ran with invalid target authority")
		return nil
	}
	requireErrorCode(t, OnEmptyBackupTarget(ctx, "%", passfile, "", reject, nil), errcode.REQ006)
	requireErrorCode(t, OnEmptyBackupTarget(ctx, targetWithPassword, passfile, "", reject, nil), errcode.REQ006)
	requireErrorCode(t, OnEmptyBackupTarget(ctx, target, passfile, "", nil, nil), errcode.REQ006)
	unknownTarget := *dsn
	unknownTarget.Path += "_absent"
	requireErrorCode(t, OnEmptyBackupTarget(ctx, unknownTarget.String(), passfile, "", reject, nil), errcode.REQ006)

	callbackFailure := errors.New("restoration failed")
	err = OnEmptyBackupTarget(ctx, target, passfile, "", func(ctx context.Context) error {
		expectBackupDenied(t, OnEmptyBackupTarget(ctx, target, passfile, "", reject, nil))
		return callbackFailure
	}, nil)
	if !errors.Is(err, callbackFailure) {
		t.Fatalf("restoration error = %v, want %v", err, callbackFailure)
	}
	expectBackupDenied(t, OnEmptyBackupTarget(ctx, target, passfile, "", func(context.Context) error { return nil }, nil))
	requireOK(t, OnEmptyBackupTarget(ctx, target, passfile, "", func(ctx context.Context) error {
		conn, err := pgx.Connect(ctx, targetWithPassword)
		if err != nil {
			return err
		}
		defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
		_, err = conn.Exec(ctx, `
			CREATE SCHEMA codename AUTHORIZATION codename_migrator;
			CREATE SCHEMA codename_queue AUTHORIZATION codename_migrator;
			CREATE SCHEMA codename_migrations AUTHORIZATION codename_migrator;
			GRANT USAGE ON SCHEMA codename, codename_queue, codename_migrations TO codename_backup;
			ALTER DEFAULT PRIVILEGES FOR ROLE codename_migrator IN SCHEMA codename, codename_queue, codename_migrations
				GRANT SELECT ON TABLES TO codename_backup;
			ALTER DEFAULT PRIVILEGES FOR ROLE codename_migrator IN SCHEMA codename, codename_queue, codename_migrations
				GRANT SELECT ON SEQUENCES TO codename_backup`)
		return err
	}, nil))
	expectBackupDenied(t, OnEmptyBackupTarget(ctx, target, passfile, "", reject, nil))
}

func expectBackupDenied(t *testing.T, err error) {
	t.Helper()
	requireErrorCode(t, err, errcode.BACKUP001)
}

func requireErrorCode(t *testing.T, err error, code errcode.Code) {
	t.Helper()
	if !errors.Is(err, code) {
		t.Fatalf("rehearsal error = %v, want %v", err, code)
	}
}

func TestRestoreDatabaseIdentityIncludesEveryFailoverAddress(t *testing.T) {
	const archive = "postgres://archive@primary:5432,standby:5433/restore?sslmode=disable"
	for _, tc := range []struct {
		name, recovery string
		want           bool
	}{
		{"IndependentLogin", "postgres://recovery@primary:5432,standby:5433/restore?sslmode=disable", true},
		{"DifferentDatabase", "postgres://recovery@primary:5432,standby:5433/other?sslmode=disable", false},
		{"DifferentPrimaryPort", "postgres://recovery@primary:5433,standby:5433/restore?sslmode=disable", false},
		{"DifferentFailoverHost", "postgres://recovery@primary:5432,other:5433/restore?sslmode=disable", false},
		{"DifferentFailoverPort", "postgres://recovery@primary:5432,standby:5434/restore?sslmode=disable", false},
		{"OmittedFailover", "postgres://recovery@primary:5432/restore?sslmode=disable", false},
		{"MalformedRecovery", "%", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := SameRestoreDatabase(archive, tc.recovery); got != tc.want {
				t.Fatalf("same restore database = %t, want %t", got, tc.want)
			}
		})
	}
	if SameRestoreDatabase("%", archive) {
		t.Fatal("accepted a malformed archive connection")
	}
}

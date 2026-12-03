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
	expectBackupDenied(t, OnEmptyBackupTarget(ctx, "%", passfile, reject))
	expectBackupDenied(t, OnEmptyBackupTarget(ctx, targetWithPassword, passfile, reject))
	expectBackupDenied(t, OnEmptyBackupTarget(ctx, target, passfile, nil))
	unknownTarget := *dsn
	unknownTarget.Path += "_absent"
	expectBackupDenied(t, OnEmptyBackupTarget(ctx, unknownTarget.String(), passfile, reject))

	callbackFailure := errors.New("restoration failed")
	err = OnEmptyBackupTarget(ctx, target, passfile, func(ctx context.Context) error {
		expectBackupDenied(t, OnEmptyBackupTarget(ctx, target, passfile, reject))
		return callbackFailure
	})
	if !errors.Is(err, callbackFailure) {
		t.Fatalf("restoration error = %v, want %v", err, callbackFailure)
	}
	expectBackupDenied(t, OnEmptyBackupTarget(ctx, target, passfile, func(context.Context) error { return nil }))
	requireOK(t, OnEmptyBackupTarget(ctx, target, passfile, func(ctx context.Context) error {
		conn, err := pgx.Connect(ctx, targetWithPassword)
		if err != nil {
			return err
		}
		defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
		_, err = conn.Exec(ctx, "CREATE SCHEMA codename; CREATE SCHEMA codename_queue; CREATE SCHEMA codename_migrations")
		return err
	}))
	expectBackupDenied(t, OnEmptyBackupTarget(ctx, target, passfile, reject))
}

func expectBackupDenied(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, errcode.BACKUP001) {
		t.Fatalf("rehearsal error = %v, want %v", err, errcode.BACKUP001)
	}
}

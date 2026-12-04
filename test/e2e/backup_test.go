//go:build linux && integration

package e2e

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/codename-dev/codename/internal/adapters/backup"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
)

type archiveObjects struct {
	data   map[string][]byte
	canary []byte
}

func (objects archiveObjects) Put(_ context.Context, key string, data []byte) error {
	if bytes.Contains(data, objects.canary) {
		return backup.ErrIntegrity
	}
	objects.data[key] = bytes.Clone(data)
	return nil
}

func (objects archiveObjects) Get(_ context.Context, key string) ([]byte, error) {
	if data, ok := objects.data[key]; ok {
		return bytes.Clone(data), nil
	}
	return nil, backup.ErrObjectMissing
}

func TestE2E08DockerPostgresRestore(t *testing.T) {
	ctx, sourceDSN := testkit.Postgres(t)
	_, targetDSN := testkit.Postgres(t)
	source, target := openDB(t, ctx, sourceDSN), openDB(t, ctx, targetDSN)

	original := rand.Text()
	for _, conn := range []*pgx.Conn{source, target} {
		_, err := conn.Exec(ctx, `CREATE ROLE codename_backup NOLOGIN NOINHERIT BYPASSRLS;
			CREATE ROLE codename_migrator NOLOGIN NOINHERIT;
			GRANT CREATE ON DATABASE `+pgx.Identifier{conn.Config().Database}.Sanitize()+` TO codename_migrator`)
		require(t, err)
	}
	_, err := source.Exec(ctx, `SET ROLE codename_migrator;
		CREATE SCHEMA codename; CREATE SCHEMA codename_queue; CREATE SCHEMA codename_migrations;
		CREATE TABLE codename.readings (id int PRIMARY KEY, value text NOT NULL);
		ALTER TABLE codename.readings ENABLE ROW LEVEL SECURITY;
		ALTER TABLE codename.readings FORCE ROW LEVEL SECURITY;
		GRANT USAGE ON SCHEMA codename, codename_queue, codename_migrations TO codename_backup;
		GRANT SELECT ON codename.readings TO codename_backup; RESET ROLE`)
	require(t, err)
	dumpDSN := testkit.BackupLogin(t, ctx, source, sourceDSN)
	require(t, err)
	_, err = source.Exec(ctx, "INSERT INTO codename.readings VALUES (1, $1)", original)
	require(t, err)

	dir := t.TempDir()
	require(t, os.Chmod(dir, 0o700))
	archive, err := backup.NewArchive(archiveObjects{data: make(map[string][]byte), canary: []byte(original)}, dir, 16*backup.ObjectSize)
	require(t, err)
	recipient, recovery, err := backup.GenerateRecoveryKey()
	require(t, err)
	defer recovery.Destroy()
	public, private, err := ed25519.GenerateKey(nil)
	require(t, err)
	defer clear(private)
	install := work.ID{6, 8}
	manifest, err := archive.Create(ctx, postgresTool(t, dumpDSN), install, time.Now(), recipient,
		func(input []byte) ([]byte, error) { return ed25519.Sign(private, input), nil })
	require(t, err)
	verified, err := archive.LoadManifest(ctx, manifest.Digest, install, public, recovery)
	require(t, err)
	require(t, archive.Verify(ctx, verified, install, public, recovery))
	verifiedAt := time.Now().UTC()

	later := rand.Text()
	_, err = source.Exec(ctx, "UPDATE codename.readings SET value = $1 WHERE id = 1", later)
	require(t, err)
	require(t, archive.Restore(ctx, verified, install, public, recovery, postgresTool(t, targetDSN)))
	requireRead(t, ctx, openDB(t, ctx, sourceDSN), later)
	requireRead(t, ctx, target, original)
	t.Logf("archive=%s created=%s verified=%s application_sha256=%x",
		manifest.Digest, manifest.CreatedAt.Format(time.RFC3339Nano), verifiedAt.Format(time.RFC3339Nano), sha256.Sum256([]byte(original)))
}

func openDB(t *testing.T, ctx context.Context, dsn string) *pgx.Conn {
	t.Helper()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal("isolated PostgreSQL connection failed")
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		require(t, conn.Close(cleanup))
	})
	return conn
}

func requireRead(t *testing.T, ctx context.Context, conn *pgx.Conn, want string) {
	t.Helper()
	_, err := conn.Exec(ctx, "CREATE ROLE e2e_reader NOLOGIN; GRANT USAGE ON SCHEMA codename TO e2e_reader; GRANT SELECT ON codename.readings TO e2e_reader; CREATE POLICY fixture_reader ON codename.readings FOR SELECT TO e2e_reader USING (true); SET ROLE e2e_reader")
	require(t, err)
	var got string
	err = conn.QueryRow(ctx, "SELECT value FROM codename.readings WHERE id = 1").Scan(&got)
	if err != nil || got != want {
		t.Fatal("application reader data differs from expected snapshot")
	}
}

func postgresTool(t *testing.T, dsn string) *backup.Postgres {
	t.Helper()
	config, err := url.Parse(dsn)
	require(t, err)
	user := config.User.Username()
	password, ok := config.User.Password()
	if !ok {
		t.Fatal("PostgreSQL fixture password missing")
	}
	dir := t.TempDir()
	require(t, os.Chmod(dir, 0o700))
	passfile := filepath.Join(dir, "passfile")
	entry := fmt.Sprintf("%s:%s:%s:%s:%s\n", config.Hostname(), config.Port(), config.Path[1:], user, password)
	require(t, os.WriteFile(passfile, []byte(entry), 0o600))
	config.User = url.User(user)
	const bin = "/usr/lib/postgresql/18/bin"
	tool, err := backup.NewPostgres(bin+"/pg_dump", bin+"/pg_restore", dir, config.String(), passfile, 30*time.Second)
	require(t, err)
	return tool
}

//go:build integration

package postgres_test

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func testWorkerWithoutSecretFiles(t *testing.T, ctx context.Context, admin *pgx.Conn, root string, dsns map[string]string) {
	t.Helper()
	installation := newFixtureID(t)
	_, err := admin.Exec(ctx, `INSERT INTO codename.installations (id, access_profile, isolation_profile, management_origin)
		VALUES ($1,'local','standard','https://worker-fixture.example.test') ON CONFLICT DO NOTHING`, installation.String())
	require(t, err)
	require(t, admin.QueryRow(ctx, "SELECT id::text FROM codename.installations").Scan((*stringID)(&installation)))
	dir, err := os.MkdirTemp("", "cn-worker-")
	require(t, err)
	defer func() { _ = os.RemoveAll(dir) }()
	socket := filepath.Join(dir, "worker.sock")
	dsnFile := filepath.Join(dir, "dsn")
	require(t, os.WriteFile(dsnFile, []byte(dsns["worker"]), 0o600))
	_, stop := startRoleBinary(t, ctx, buildServer(t, ctx, root, dir), "worker", []string{
		"CODENAME_INSTALLATION_ID=" + installation.String(),
		"CODENAME_DATABASE_DSN_FILE=" + dsnFile,
		"CODENAME_CHECKPOINT_WORKER_ONLY=1",
		"CODENAME_REGISTRY_INSPECTION_SOCKET=" + socket,
		"CODENAME_REGISTRY_INSPECTION_API_UID=" + strconv.Itoa(os.Geteuid()+1),
	})
	defer stop()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if info, err := os.Stat(socket); err == nil && info.Mode()&os.ModeSocket != 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("worker did not start IPC without secret key files")
}

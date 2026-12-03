//go:build integration

package postgres_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

// testWorkerWithoutSecretFiles starts the configured worker with missing,
// malformed and partly broken key files. It must start each time and adopt
// only the purposes whose keys open, which its key history shows.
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
	migrateFixtureQueue(t, ctx, admin, installation)
	roleFile := filepath.Join(dir, "server.json")
	dsnFile := filepath.Join(dir, "dsn")
	require(t, os.WriteFile(dsnFile, []byte(dsns["worker"]), 0o600))
	cfg, err := json.Marshal(map[string]any{"Installation": installation, "DatabaseDSNFile": dsnFile,
		"WorkerPrincipal": newFixtureID(t), "WorkerSocket": map[string]any{"Path": filepath.Join(dir, "signer.sock"), "PeerUID": os.Geteuid() + 1}})
	require(t, err)
	require(t, os.WriteFile(roleFile, cfg, 0o600))
	masterFile, manifestFile := filepath.Join(dir, "secret-master.age"), filepath.Join(dir, "secret-keys.json")
	masterPublic, master, err := secrets.GenerateMasterKey()
	require(t, err)
	defer master.Destroy()
	pull := workerKeyEntry(t, masterPublic, "registry-pull")
	cases := []struct {
		name     string
		manifest any
		adopted  []string
	}{
		{name: "missing"},
		{name: "malformed", manifest: "not a manifest"},
		{name: "one purpose broken", manifest: map[string]any{"registry-pull": []secrets.WrappedStorageKey{pull}, "runtime": 17},
			adopted: []string{"registry-pull"}},
	}
	binary := buildServer(t, ctx, root, dir)
	for _, test := range cases {
		for _, path := range []string{masterFile, manifestFile, socket} {
			require(t, os.RemoveAll(path))
		}
		if test.manifest != nil {
			require(t, master.Reveal(func(raw []byte) error { return os.WriteFile(masterFile, raw, 0o400) }))
			data, err := json.Marshal(test.manifest)
			require(t, err)
			require(t, os.WriteFile(manifestFile, data, 0o400))
		}
		_, stop := startRoleBinary(t, ctx, binary, "worker", []string{
			"CODENAME_ROLE_CONFIG=" + roleFile,
			"CODENAME_REGISTRY_INSPECTION_SOCKET=" + socket,
			"CODENAME_REGISTRY_INSPECTION_API_UID=" + strconv.Itoa(os.Geteuid()+1),
			"CODENAME_SECRET_MASTER_KEY_FILE=" + masterFile,
			"CODENAME_SECRET_KEYS_FILE=" + manifestFile,
		})
		waitForSocket(t, socket, test.name)
		// The worker records adopted key IDs before it opens its IPC socket.
		rows, err := admin.Query(ctx, `SELECT DISTINCT purpose FROM codename.storage_key_history WHERE installation_id=$1 ORDER BY purpose`, installation.String())
		require(t, err)
		adopted, err := pgx.CollectRows(rows, pgx.RowTo[string])
		require(t, err)
		stop()
		if !slices.Equal(adopted, test.adopted) {
			t.Fatalf("%s: worker adopted %v, want %v", test.name, adopted, test.adopted)
		}
	}
}

func waitForSocket(t *testing.T, socket, name string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if info, err := os.Stat(socket); err == nil && info.Mode()&os.ModeSocket != 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s: worker did not start IPC", name)
}

func workerKeyEntry(t *testing.T, master string, purpose ports.SecretPurpose) secrets.WrappedStorageKey {
	t.Helper()
	public, wrapped, err := secrets.GenerateStorageKey(master, purpose)
	require(t, err)
	id, err := secrets.StorageKeyID(public)
	require(t, err)
	return secrets.WrappedStorageKey{KeyID: id, Wrapped: wrapped, State: secrets.StorageKeyActive}
}

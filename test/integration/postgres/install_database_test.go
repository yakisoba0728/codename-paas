//go:build integration

package postgres_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/pki"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5"
	tcexec "github.com/testcontainers/testcontainers-go/exec"
)

func TestInstallDatabaseCommand(t *testing.T) {
	goose := os.Getenv("CN_TEST_GOOSE")
	if goose == "" {
		t.Skip("CN_TEST_GOOSE points to the pinned goose tool")
	}
	ctx, adminDSN, node := testkit.PostgresContainer(t)
	admin := connect(t, ctx, adminDSN)
	root, err := filepath.Abs("../../..")
	require(t, err)
	directory := t.TempDir()
	require(t, os.Chmod(directory, 0o700))
	binary := buildServer(t, ctx, root, directory)
	cli := setupCommandFixture{ctx: ctx, node: node, dir: "/tmp/cn-db-install-" + strings.ToLower(rand.Text())}
	cli.run(t, true, "mkdir", "-m", "0711", cli.dir, cli.path("credentials"))
	cli.enableCoverage(t)
	require(t, node.CopyFileToContainer(ctx, binary, cli.path("server"), 0o700))
	require(t, node.CopyFileToContainer(ctx, goose, cli.path("goose"), 0o700))
	address, err := url.Parse(adminDSN)
	require(t, err)
	host := address.Host
	address.Host = "127.0.0.1:5432"
	require(t, node.CopyToContainer(ctx, []byte(address.String()), cli.path("administrator.dsn"), 0o400))
	owners := map[string]int{"api": 21003, "worker": 21001, "gateway": 21002, "signer": 21004, "backup": 0, "migrator": 0, "recovery": 0}
	configureInstallDatabase(t, cli, owners)

	installation := newFixtureID(t)
	command := []string{cli.path("server"), "install", "database", "--installation", installation.String(),
		"--db-logins-file", cli.path("database.json"), "--goose", cli.path("goose")}
	assertInterruptedDatabaseSetup(t, admin, cli, command)
	loginDirectory := cli.path("credentials/initial")
	initial := readInstalledDSNs(t, cli, loginDirectory, owners)
	if result := cli.run(t, true, command...); result != loginDirectory {
		t.Fatalf("installation returned an unexpected credential path")
	}
	cli.run(t, true, "chmod", "0711", loginDirectory)
	assertRepeatedDatabaseSetup(t, admin, cli, command, loginDirectory, owners, initial)
	other := slices.Clone(command)
	other[4] = newFixtureID(t).String()
	if output := cli.run(t, false, other...); !strings.Contains(output, "River queue policies do not match this installation") {
		t.Fatal("the installer did not preserve the original River installation binding")
	}

	local := make(map[string]string, 4)
	for _, role := range []string{"api", "worker", "gateway", "signer"} {
		dsn, err := url.Parse(initial[role])
		require(t, err)
		dsn.Host = host
		local[role] = dsn.String()
	}
	checkBootstrapTokenRevocation(t, ctx, admin)
	verifyInstalledProcesses(t, admin, cli, binary, directory, installation, loginDirectory, local)
	cli.run(t, true, "chmod", "0755", cli.dir, cli.path("server"))
	assertPublishedSigner(t, admin, cli, installation, loginDirectory, initial["signer"], owners["signer"])
	rotated := rotateInstalledLogins(t, admin, cli, installation, owners, initial)
	replacement := readInstalledDSNs(t, cli, rotated, owners)
	assertPublishedSigner(t, admin, cli, installation, rotated, replacement["signer"], owners["signer"])
}

func configureInstallDatabase(t *testing.T, cli setupCommandFixture, owners map[string]int) {
	t.Helper()
	roles := make(map[string]map[string]int, len(owners))
	for role, uid := range owners {
		roles[role] = map[string]int{"uid": uid}
	}
	config, err := json.Marshal(map[string]any{
		"dsn_file": cli.path("administrator.dsn"), "directory": cli.path("credentials"), "roles": roles,
	})
	require(t, err)
	require(t, cli.node.CopyToContainer(cli.ctx, config, cli.path("database.json"), 0o400))
}

func assertInterruptedDatabaseSetup(t *testing.T, admin *pgx.Conn, cli setupCommandFixture, command []string) {
	t.Helper()
	execute(t, cli.ctx, admin, `
CREATE FUNCTION public.fail_installation_test() RETURNS event_trigger LANGUAGE plpgsql AS $$
BEGIN
    IF current_user='codename_migrator' AND EXISTS (
        SELECT FROM pg_event_trigger_ddl_commands() d JOIN pg_attribute a ON a.attrelid=d.objid
        WHERE d.command_tag='ALTER TABLE' AND d.object_identity='codename.mfa_challenges'
          AND a.attname='credential_generation' AND NOT a.attisdropped
    ) THEN
        RAISE EXCEPTION 'fixture interruption in migration 0002';
    END IF;
END
$$;
CREATE EVENT TRIGGER fail_installation_test ON ddl_command_end EXECUTE FUNCTION public.fail_installation_test();`)
	if output := cli.run(t, false, command...); !strings.Contains(output, "process execution failed") {
		t.Fatalf("the installer did not reach the interrupted migration: %s", output)
	}
	var version int64
	require(t, admin.QueryRow(cli.ctx, `SELECT max(version_id) FROM codename_migrations.goose_db_version WHERE is_applied`).Scan(&version))
	if version != 1 {
		t.Fatalf("interrupted migration history ended at version %d", version)
	}
	execute(t, cli.ctx, admin, "DROP EVENT TRIGGER fail_installation_test; DROP FUNCTION public.fail_installation_test()")
}

func readInstalledDSNs(t *testing.T, cli setupCommandFixture, directory string, owners map[string]int) map[string]string {
	t.Helper()
	if mode := cli.run(t, true, "stat", "-c", "%a %u", directory); mode != "755 0" {
		t.Fatalf("unexpected credential directory permissions: %s", mode)
	}
	dsns := make(map[string]string, len(owners))
	for role, uid := range owners {
		path := filepath.Join(directory, role+".dsn")
		if mode := cli.run(t, true, "stat", "-c", "%a %u", path); mode != "600 "+strconv.Itoa(uid) {
			t.Fatalf("incorrect credential ownership for %s: %s", role, mode)
		}
		file, err := cli.node.CopyFileFromContainer(cli.ctx, path)
		require(t, err)
		raw, err := io.ReadAll(file)
		require(t, err)
		require(t, file.Close())
		dsns[role] = strings.TrimSpace(string(raw))
		clear(raw)
	}
	return dsns
}

func assertRepeatedDatabaseSetup(t *testing.T, admin *pgx.Conn, cli setupCommandFixture, command []string,
	directory string, owners map[string]int, initial map[string]string) {
	t.Helper()
	readHistory := func() int {
		t.Helper()
		var total, unique int
		require(t, admin.QueryRow(cli.ctx, `SELECT count(*),count(DISTINCT version_id)
FROM codename_migrations.goose_db_version WHERE version_id>0 AND is_applied`).Scan(&total, &unique))
		if total <= 1 || total != unique {
			t.Fatalf("invalid migration history: %d applied, %d unique", total, unique)
		}
		return total
	}
	count := readHistory()
	if result := cli.run(t, true, command...); result != directory || readHistory() != count {
		t.Fatal("a repeated installation changed the credential path or migration history")
	}
	for role, dsn := range readInstalledDSNs(t, cli, directory, owners) {
		if dsn != initial[role] {
			t.Fatalf("a repeated installation changed the %s credential", role)
		}
	}
}

func verifyInstalledProcesses(t *testing.T, admin *pgx.Conn, cli setupCommandFixture, binary, directory string,
	installation work.ID, credentials string, dsns map[string]string) {
	t.Helper()
	key := make([]byte, ed25519.SeedSize)
	rand.Read(key)
	defer clear(key)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require(t, err)
	clear(private)
	require(t, cli.node.CopyToContainer(cli.ctx, key, cli.path("identity"), 0o600))
	require(t, cli.node.CopyToContainer(cli.ctx, public, cli.path("work.pub"), 0o600))
	address := loopbackAddress(t, cli.ctx)
	token := cli.issue(t, []string{cli.path("server"), "init", "--installation", installation.String(),
		"--recovery-dsn-file", filepath.Join(credentials, "recovery.dsn"), "--identity-key-file", cli.path("identity"),
		"--setup-token-file", cli.path("setup-token"), "--management-origin", "http://" + address,
		"--work-key-id", "initial-work", "--work-public-key-file", cli.path("work.pub"),
		"--work-key-expires-at", time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
	_, stop := startInstalledAPI(t, cli.ctx, installation.String(), address, dsns["api"], binary, directory, token, key)
	defer stop()
	for _, stop := range startInstalledDatabaseRoles(t, cli.ctx, binary, directory, installation, dsns) {
		defer stop()
	}
	logins := make([]string, 0, len(dsns))
	for _, dsn := range dsns {
		address, err := url.Parse(dsn)
		require(t, err)
		logins = append(logins, address.User.Username())
	}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		var connected int
		require(t, admin.QueryRow(cli.ctx, `SELECT count(DISTINCT usename) FROM pg_stat_activity
WHERE datname=current_database() AND usename::text=ANY($1::text[])`, logins).Scan(&connected))
		if connected == 4 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("the four control-plane roles did not connect with the generated logins")
}

func startInstalledDatabaseRoles(t *testing.T, ctx context.Context, binary, directory string, installation work.ID, dsns map[string]string) []func() {
	t.Helper()
	write := func(name string, body []byte) string {
		path := filepath.Join(directory, name)
		require(t, os.WriteFile(path, body, 0o600))
		return path
	}
	raw, key, err := pki.CreateRoot(time.Now().Add(-time.Second), time.Hour)
	require(t, err)
	defer clear(key)
	encodedKey, err := x509.MarshalPKCS8PrivateKey(key)
	require(t, err)
	defer clear(encodedKey)
	ca := write("node.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}))
	tlsKey := write("tls.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encodedKey}))
	seed := make([]byte, ed25519.SeedSize)
	rand.Read(seed)
	defer clear(seed)
	socket := func(name string) map[string]any {
		return map[string]any{"Path": filepath.Join(directory, name), "PeerUID": os.Geteuid() + 1}
	}
	var stops []func()
	for _, role := range []string{"signer", "gateway", "worker"} {
		config := map[string]any{
			"Installation": installation, "DatabaseDSNFile": write(role+".dsn", []byte(dsns[role])),
			"Listen": loopbackAddress(t, ctx), "NodeCA": ca, "TLSCertificate": ca, "TLSKey": tlsKey,
			"SigningSeed": write(role+".seed", seed), "SigningKeyID": "initial-work",
			"WorkerPrincipal": newFixtureID(t), "WorkerSocket": socket("worker.sock"), "GatewaySocket": socket("gateway.sock"),
		}
		body, err := json.Marshal(config)
		require(t, err)
		_, stop := startRoleBinary(t, ctx, binary, role, []string{"CODENAME_ROLE_CONFIG=" + write(role+".json", body)})
		stops = append(stops, stop)
	}
	return stops
}

func rotateInstalledLogins(t *testing.T, admin *pgx.Conn, cli setupCommandFixture, installation work.ID,
	owners map[string]int, initial map[string]string) string {
	t.Helper()
	_, err := admin.Exec(cli.ctx, "UPDATE codename.installations SET issuance_locked=true WHERE id=$1", installation.String())
	require(t, err)
	roles := make(map[string]map[string]any, len(owners))
	for role, uid := range owners {
		address, err := url.Parse(initial[role])
		require(t, err)
		roles[role] = map[string]any{"uid": uid, "previous_login": address.User.Username()}
	}
	config, err := json.Marshal(map[string]any{
		"dsn_file": cli.path("administrator.dsn"), "directory": cli.path("credentials"), "roles": roles,
	})
	require(t, err)
	require(t, cli.node.CopyToContainer(cli.ctx, config, cli.path("rotation.json"), 0o400))
	return cli.run(t, true, "env", "CODENAME_INSTALLATION_ID="+installation.String(),
		cli.path("server"), "install", "rotate-db-logins", "--db-logins-file", cli.path("rotation.json"))
}

func assertPublishedSigner(t *testing.T, admin *pgx.Conn, cli setupCommandFixture, installation work.ID, directory, dsn string, uid int) {
	t.Helper()
	roleUID := strconv.Itoa(uid)
	live := cli.path("signer-" + strings.ToLower(rand.Text()))
	cli.run(t, true, "install", "-d", "-m", "0700", "-o", roleUID, live)
	seed := make([]byte, ed25519.SeedSize)
	rand.Read(seed)
	defer clear(seed)
	raw, caKey, err := pki.CreateRoot(time.Now().Add(-time.Second), time.Hour)
	require(t, err)
	clear(caKey)
	ca := filepath.Join(live, "node.pem")
	require(t, cli.node.CopyToContainer(cli.ctx, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}), ca, 0o644))
	config, err := json.Marshal(map[string]any{
		"Installation": installation, "DatabaseDSNFile": filepath.Join(directory, "signer.dsn"),
		"SigningSeed": filepath.Join(live, "seed"), "SigningKeyID": "initial-work", "NodeCA": ca,
		"GatewaySocket": map[string]any{"Path": filepath.Join(live, "gateway.sock"), "PeerUID": 21002},
		"WorkerSocket":  map[string]any{"Path": filepath.Join(live, "worker.sock"), "PeerUID": 21001},
	})
	require(t, err)
	seedPath, configPath := filepath.Join(live, "seed"), filepath.Join(live, "role.json")
	require(t, cli.node.CopyToContainer(cli.ctx, seed, seedPath, 0o600))
	require(t, cli.node.CopyToContainer(cli.ctx, config, configPath, 0o600))
	cli.run(t, true, "chown", roleUID, seedPath, configPath)

	result := make(chan string, 1)
	go func() {
		status, output, err := cli.node.Exec(cli.ctx, []string{"timeout", "5s", "env",
			"CODENAME_ROLE_CONFIG=" + configPath, cli.path("server"), "--role", "signer"}, tcexec.WithUser(roleUID+":"+roleUID), tcexec.Multiplexed())
		switch {
		case err != nil:
			result <- err.Error()
		case status != 124:
			body, _ := io.ReadAll(output)
			result <- strings.TrimSpace(string(body))
		default:
			result <- ""
		}
	}()
	address, err := url.Parse(dsn)
	require(t, err)
	var connected bool
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		require(t, admin.QueryRow(cli.ctx, `SELECT EXISTS (SELECT FROM pg_stat_activity
WHERE datname=current_database() AND usename=$1)`, address.User.Username()).Scan(&connected))
		if connected {
			break
		}
	}
	if failure := <-result; !connected || failure != "" {
		t.Fatalf("signer UID %d could not start with the published credential: %s", uid, failure)
	}
}

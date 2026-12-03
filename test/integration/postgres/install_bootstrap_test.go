//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/testkit"
	"github.com/testcontainers/testcontainers-go"
	tcexec "github.com/testcontainers/testcontainers-go/exec"
)

func TestInstallBootstrapCommand(t *testing.T) {
	ctx, adminDSN, node := testkit.PostgresContainer(t)
	admin := connect(t, ctx, adminDSN)
	root, err := filepath.Abs("../../..")
	require(t, err)
	dsns := provision(t, ctx, admin, adminDSN)
	run(t, ctx, os.Getenv("CN_TEST_GOOSE"), "-env", migrationEnv(t, dsns["migrator"], "codename_migrator"),
		"-dir", filepath.Join(root, "db/migrations"), "-table", "codename_migrations.goose_db_version", "up")

	cli := setupCommandFixture{ctx: ctx, node: node, dir: "/tmp/cn-setup-" + strings.ToLower(rand.Text())}
	cli.run(t, true, "mkdir", "-m", "0700", cli.dir)
	cli.enableCoverage(t)
	dir, err := os.MkdirTemp("", "cn-setup-")
	require(t, err)
	t.Cleanup(func() { require(t, os.RemoveAll(dir)) })
	binary := buildServer(t, ctx, root, dir)
	require(t, node.CopyFileToContainer(ctx, binary, cli.path("server"), 0o700))
	key := make([]byte, 32)
	rand.Read(key)
	defer clear(key)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require(t, err)
	clear(private)

	recovery, err := url.Parse(dsns["recovery"])
	require(t, err)
	recovery.Host = "127.0.0.1:5432"
	require(t, node.CopyToContainer(ctx, []byte(recovery.String()), cli.path("recovery"), 0o600))
	require(t, node.CopyToContainer(ctx, key, cli.path("identity"), 0o600))
	require(t, node.CopyToContainer(ctx, public, cli.path("work.pub"), 0o600))
	installation := newFixtureID(t)
	address := loopbackAddress(t, ctx)
	origin := "http://" + address
	shared := []string{cli.path("server"), "init", "--installation", installation.String(),
		"--recovery-dsn-file", cli.path("recovery"), "--identity-key-file", cli.path("identity"), "--setup-token-file", cli.path("setup-token")}
	initial := append(slices.Clone(shared), "--access", "local", "--management-origin", origin,
		"--work-key-id", "initial-work", "--work-public-key-file", cli.path("work.pub"),
		"--work-key-expires-at", time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
	resume := append(slices.Clone(shared), "--resume")

	cli.run(t, true, "chmod", "0644", cli.path("identity"))
	cli.run(t, false, initial...)
	var count int
	require(t, admin.QueryRow(ctx, "SELECT count(*) FROM codename.installations").Scan(&count))
	if count != 0 {
		t.Fatal("setup wrote an installation with insecure input")
	}
	cli.run(t, true, "chmod", "0600", cli.path("identity"))
	first := cli.issue(t, initial)
	cli.run(t, false, initial...)
	var unlocked bool
	var registered []byte
	require(t, admin.QueryRow(ctx, `SELECT NOT i.issuance_locked, k.public_key
		FROM codename.installations i JOIN codename.trust_keys k ON i.id=k.installation_id
		WHERE i.id=$1 AND i.management_origin=$2 AND k.key_id='initial-work' AND k.purpose='work-signing'
			AND k.trust_generation=1 AND k.not_before <= now() AND k.expires_at > now()`, installation, origin).Scan(&unlocked, &registered))
	if !unlocked || !bytes.Equal(public, registered) {
		t.Fatal("fresh installation or signing key is incomplete")
	}
	second := cli.issue(t, resume)
	if first == second {
		t.Fatal("resume reused the setup token")
	}
	if !strings.HasPrefix(second, "cdn_st_") || len(second) != 50 {
		t.Fatalf("setup token format is invalid (size %d)", len(second))
	}
	fixture, stop := startInstalledAPI(t, ctx, installation.String(), address, dsns["api"], binary, dir, first, key)
	defer stop()
	fixture.call(t, true, "POST", "/api/v1/bootstrap/begin", first,
		map[string]any{"account": apiAccount, "password": fixture.password}, 401, nil)
	fixture.setupToken = second
	fixture.useBootstrapSocket(t, fixture.socket, 3*time.Second)
	fixture.bootstrap(t)
	cli.run(t, false, resume...)
}

type setupCommandFixture struct {
	ctx  context.Context
	node testcontainers.Container
	dir  string
}

func (f setupCommandFixture) path(name string) string { return filepath.Join(f.dir, name) }

func (f setupCommandFixture) run(t *testing.T, success bool, args ...string) string {
	t.Helper()
	options := []tcexec.ProcessOption{tcexec.WithUser("0:0"), tcexec.Multiplexed()}
	if os.Getenv("CN_TEST_API_COVERDIR") != "" {
		options = append(options, tcexec.WithEnv([]string{"GOCOVERDIR=" + f.path("covdata")}))
	}
	status, stream, err := f.node.Exec(f.ctx, args, options...)
	require(t, err)
	body, err := io.ReadAll(stream)
	require(t, err)
	if (status == 0) != success {
		t.Fatalf("unexpected %s %s exit status %d", filepath.Base(args[0]), args[1], status)
	}
	return strings.TrimSpace(string(body))
}

func (f setupCommandFixture) enableCoverage(t *testing.T) {
	t.Helper()
	host := os.Getenv("CN_TEST_API_COVERDIR")
	if host == "" {
		return
	}
	covdata := f.path("covdata")
	f.run(t, true, "mkdir", "-m", "0700", covdata)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(f.ctx), 30*time.Second)
		defer cancel()
		f.ctx = ctx
		for name := range strings.FieldsSeq(f.run(t, true, "ls", "-1", covdata)) {
			if filepath.Base(name) != name || !strings.HasPrefix(name, "covmeta.") && !strings.HasPrefix(name, "covcounters.") {
				t.Fatal("unexpected file in installation coverage directory")
			}
			file, err := f.node.CopyFileFromContainer(f.ctx, filepath.Join(covdata, name))
			require(t, err)
			body, err := io.ReadAll(file)
			require(t, file.Close())
			require(t, err)
			require(t, os.WriteFile(filepath.Join(host, name), body, 0o600))
		}
	})
}

func (f setupCommandFixture) issue(t *testing.T, args []string) string {
	t.Helper()
	path := f.path("setup-token")
	if out := f.run(t, true, args...); out != path {
		t.Fatal("setup command did not return only the token path")
	}
	if mode := f.run(t, true, "stat", "-c", "%a %u", path); mode != "600 0" {
		t.Fatalf("unexpected setup token file mode and owner %q", mode)
	}
	file, err := f.node.CopyFileFromContainer(f.ctx, path)
	require(t, err)
	defer func() { require(t, file.Close()) }()
	body, err := io.ReadAll(file)
	require(t, err)
	defer clear(body)
	if len(body) == 0 {
		t.Fatal("setup token file is empty")
	}
	return string(body)
}

func startInstalledAPI(t *testing.T, ctx context.Context, installation, address, dsn, binary, dir, token string, key []byte) (apiFixture, func()) {
	t.Helper()
	socket, dsnFile, keyFile := filepath.Join(dir, "api.sock"), filepath.Join(dir, "dsn"), filepath.Join(dir, "key")
	require(t, os.WriteFile(dsnFile, []byte(dsn), 0o600))
	require(t, os.WriteFile(keyFile, key, 0o600))
	transport := &http.Transport{DisableKeepAlives: true}
	t.Cleanup(transport.CloseIdleConnections)
	fixture := apiFixture{ctx: ctx, origin: "http://" + address, socket: socket, password: rand.Text(), setupToken: token,
		management: &http.Client{Transport: transport, Timeout: 5 * time.Second}}
	fixture.useBootstrapSocket(t, socket, 3*time.Second)
	_, stop := startRoleBinary(t, ctx, binary, "api", []string{
		"CODENAME_INSTALLATION_ID=" + installation,
		"CODENAME_MANAGEMENT_ADDRESS=" + address,
		"CODENAME_BOOTSTRAP_SOCKET=" + socket,
		"CODENAME_IDENTITY_KEY_FILE=" + keyFile,
		"CODENAME_DATABASE_DSN_FILE=" + dsnFile,
	})
	fixture.waitReady(t)
	return fixture, stop
}

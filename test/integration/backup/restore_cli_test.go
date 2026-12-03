//go:build integration && linux

package backup_test

import (
	"context"
	"encoding/json"
	"io"
	"net/url"
	"os"
	"testing"

	"github.com/codename-dev/codename/internal/cp/bootstrap"
	local "github.com/codename-dev/codename/internal/cp/local/recovery"
	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/testcontainers/testcontainers-go"
	tcexec "github.com/testcontainers/testcontainers-go/exec"
)

type restoreCLI struct {
	container testcontainers.Container
}

func newRestoreCLI(t *testing.T, ctx context.Context, node testcontainers.Container, dsn string) restoreCLI {
	t.Helper()
	fixture := restoreCLI{container: node}
	executable, err := os.Executable()
	must(t, err)
	must(t, node.CopyFileToContainer(ctx, executable, "/tmp/restore.test", 0o755))
	fixture.database(t, ctx, "/tmp/recovery-dsn", dsn)
	return fixture
}

func (c restoreCLI) database(t *testing.T, ctx context.Context, path, dsn string) {
	t.Helper()
	address, err := url.Parse(dsn)
	must(t, err)
	address.Host = "127.0.0.1:5432"
	c.file(t, ctx, path, []byte(address.String()))
}

func (c restoreCLI) file(t *testing.T, ctx context.Context, path string, value []byte) {
	t.Helper()
	must(t, c.container.CopyToContainer(ctx, value, path, 0o400))
}

func (c restoreCLI) run(t *testing.T, ctx context.Context, want int, args ...string) []byte {
	t.Helper()
	command := append([]string{"/tmp/restore.test", "-test.run=^TestRestoreCLIProcess$", "--", "restore"}, args...)
	status, stream, err := c.container.Exec(ctx, command, tcexec.WithUser("0:0"), tcexec.Multiplexed(),
		tcexec.WithEnv([]string{"CODENAME_RESTORE_CLI_CHILD=1", "CODENAME_INSTALLATION_ID=" + installation.String(),
			"CODENAME_RECOVERY_DATABASE_DSN_FILE=/tmp/recovery-dsn",
			"CODENAME_DATABASE_DSN_FILE=/tmp/api-dsn", "CODENAME_IDENTITY_KEY_FILE=/tmp/identity-key"}))
	must(t, err)
	data, err := io.ReadAll(stream)
	must(t, err)
	if status != want {
		t.Fatalf("restore %s exited %d, want %d: %s", args[0], status, want, data)
	}
	return data
}

func (c restoreCLI) stage(t *testing.T, ctx context.Context, want recovery.Stage, args ...string) {
	t.Helper()
	data := c.run(t, ctx, 0, args...)
	var status recovery.Status
	must(t, json.Unmarshal(data, &status))
	if status.Stage != want {
		t.Fatalf("restore %s reached %s, want %s", args[0], status.Stage, want)
	}
}

func TestRestoreCLIProcess(t *testing.T) {
	if os.Getenv("CODENAME_RESTORE_CLI_CHILD") != "1" {
		return
	}
	for i, arg := range os.Args {
		if arg == "--" {
			os.Exit(bootstrap.Run(t.Context(), os.Args[i+1:], os.Stdout))
		}
	}
	t.Fatal("missing restore command")
}

const checkpointUIDFixture = "/tmp/checkpoint-access-fixture"

func checkCheckpointCredentialUIDs(t *testing.T, ctx context.Context, cli restoreCLI) {
	t.Helper()
	for _, check := range []struct {
		stage, user string
	}{
		{"create", "0:0"},
		{"read", "65534:65534"},
		{"deny", "65533:65533"},
	} {
		command := []string{"/tmp/restore.test", "-test.run=^TestCheckpointCredentialProcess$"}
		code, out, err := cli.container.Exec(ctx, command, tcexec.WithUser(check.user), tcexec.Multiplexed(),
			tcexec.WithEnv([]string{"CODENAME_CHECKPOINT_UID_FIXTURE=" + check.stage}))
		must(t, err)
		if code != 0 {
			data, err := io.ReadAll(out)
			must(t, err)
			t.Fatalf("credential access as UID %s failed: %s", check.user, data)
		}
	}
}

func TestCheckpointCredentialProcess(t *testing.T) {
	const workerUID = 65534
	path := local.CheckpointCredentialPath(checkpointUIDFixture, 2)
	switch os.Getenv("CODENAME_CHECKPOINT_UID_FIXTURE") {
	case "create":
		must(t, local.PrepareCheckpointDirectory(checkpointUIDFixture))
		must(t, local.ReplaceCheckpointCredential(path, workerUID, []byte("fixture"), func() error { return nil }))
		info, err := os.Stat(path)
		must(t, err)
		if info.Mode() != 0o400 {
			t.Fatal("credential was created with unsafe permissions")
		}
		raw, err := local.ReadCheckpointCredential(path, workerUID)
		must(t, err)
		clear(raw)
	case "read":
		raw, err := local.ReadCheckpointCredential(path, workerUID)
		must(t, err)
		if string(raw) != "fixture" {
			t.Fatal("worker did not read the current credential")
		}
	case "deny":
		if _, err := local.ReadCheckpointCredential(path, workerUID); err == nil {
			t.Fatal("another UID read the worker credential")
		}
	}
}

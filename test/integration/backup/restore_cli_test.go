//go:build integration && linux

package backup_test

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/testcontainers/testcontainers-go"
	tcexec "github.com/testcontainers/testcontainers-go/exec"
)

type restoreCLI struct {
	container testcontainers.Container
	coverdir  string
}

func newRestoreCLI(t *testing.T, ctx context.Context, node testcontainers.Container, dsn string) restoreCLI {
	t.Helper()
	fixture := restoreCLI{container: node}
	executable, err := os.Executable()
	must(t, err)
	must(t, node.CopyFileToContainer(ctx, executable, "/tmp/restore.test", 0o700))
	fixture.database(t, ctx, "/tmp/recovery-dsn", dsn)
	if dir := os.Getenv("CN_TEST_BACKUP_COVERDIR"); dir != "" {
		fixture.coverdir = "/tmp/restore-coverage"
		status, _, err := node.Exec(ctx, []string{"mkdir", "-m", "0700", fixture.coverdir}, tcexec.WithUser("0:0"))
		must(t, err)
		if status != 0 {
			t.Fatalf("create restore coverage directory: exit %d", status)
		}
		t.Cleanup(func() { fixture.collectCoverage(t, context.WithoutCancel(ctx), dir) })
	}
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
	return c.runForInstallation(t, ctx, installation.String(), want, args...)
}

func (c restoreCLI) runForInstallation(t *testing.T, ctx context.Context, installationID string, want int, args ...string) []byte {
	t.Helper()
	return c.runCommand(t, ctx, installationID, want, append([]string{"restore"}, args...)...)
}

func (c restoreCLI) runCommand(t *testing.T, ctx context.Context, installationID string, want int, args ...string) []byte {
	t.Helper()
	command := append([]string{"timeout", "--signal=KILL", "15s", "/tmp/restore.test", "-test.run=^TestRestoreCLIProcess$", "--"}, args...)
	env := []string{"CODENAME_RESTORE_CLI_CHILD=1", "CODENAME_INSTALLATION_ID=" + installationID,
		"CODENAME_RECOVERY_DATABASE_DSN_FILE=/tmp/recovery-dsn",
		"CODENAME_DATABASE_DSN_FILE=/tmp/api-dsn", "CODENAME_IDENTITY_KEY_FILE=/tmp/identity-key"}
	if c.coverdir != "" {
		env = append(env, "GOCOVERDIR="+c.coverdir)
	}
	status, stream, err := c.container.Exec(ctx, command, tcexec.WithUser("0:0"), tcexec.Multiplexed(), tcexec.WithEnv(env))
	must(t, err)
	data, err := io.ReadAll(stream)
	must(t, err)
	if status != want {
		t.Fatalf("%s exited %d, want %d: %s", args[0], status, want, data)
	}
	return data
}

func (c restoreCLI) collectCoverage(t *testing.T, ctx context.Context, directory string) {
	t.Helper()
	status, stream, err := c.container.Exec(ctx, []string{"tar", "-C", c.coverdir, "-cf", "-", "."},
		tcexec.WithUser("0:0"), tcexec.Multiplexed())
	must(t, err)
	if status != 0 {
		t.Fatalf("read restore coverage directory: exit %d", status)
	}
	// A fixture subdirectory keeps covcounter names from different container PIDs distinct.
	output, err := os.MkdirTemp(directory, "restore-")
	must(t, err)
	root, err := os.OpenRoot(output)
	must(t, err)
	defer func() { must(t, root.Close()) }()
	archive := tar.NewReader(stream)
	for {
		entry, err := archive.Next()
		if errors.Is(err, io.EOF) {
			return
		}
		must(t, err)
		name := filepath.Base(entry.Name)
		if entry.Typeflag != tar.TypeReg || (!strings.HasPrefix(name, "covmeta.") && !strings.HasPrefix(name, "covcounters.")) {
			continue
		}
		file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		must(t, err)
		_, err = io.Copy(file, archive)
		closeErr := file.Close()
		must(t, err)
		must(t, closeErr)
	}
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

func checkCheckpointCredentialUIDs(t *testing.T, ctx context.Context, cli restoreCLI) {
	t.Helper()
	executable := os.Getenv("CN_TEST_CHECKPOINT_CREDENTIAL_BINARY")
	if executable == "" {
		t.Skip("CN_TEST_CHECKPOINT_CREDENTIAL_BINARY is required for the cross-UID fixture")
	}
	const binary = "/tmp/checkpoint-permissions.test"
	must(t, cli.container.CopyFileToContainer(ctx, executable, binary, 0o755))
	for _, check := range []struct {
		stage, user string
	}{
		{"create", "0:0"},
		{"read", "65534:65534"},
		{"deny", "65533:65533"},
	} {
		command := []string{binary, "-test.run=^TestCheckpointCredentialProcess$"}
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

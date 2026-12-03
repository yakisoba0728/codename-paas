//go:build integration

package execargv

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// BuildFixtureAPI builds the real API process for the PostgreSQL integration fixture.
func BuildFixtureAPI(ctx context.Context, root, binary string, coverage bool) ([]byte, error) {
	args := []string{"build", "-o", binary}
	if coverage {
		args = append(args, "-cover", "-covermode=atomic", "-coverpkg=./cmd/codename-server,./internal/adapters/postgres")
	}
	args = append(args, "./cmd/codename-server")
	command, err := fixtureCommand(ctx, "go", args)
	if err != nil {
		return nil, err
	}
	command.Dir = root
	output, err := command.CombinedOutput()
	if err != nil {
		return output, err
	}
	return output, os.Chmod(binary, 0o700)
}

// StartFixtureAPI starts the built server with the API role for lifecycle tests.
func StartFixtureAPI(ctx context.Context, binary string, env []string, stderr io.Writer) (*os.Process, func() error, error) {
	if !filepath.IsAbs(binary) || filepath.Base(binary) != "codename-server" {
		return nil, nil, ErrPolicy
	}
	command, err := fixtureCommand(ctx, binary, []string{"--role", "api"})
	if err != nil {
		return nil, nil, err
	}
	for _, value := range os.Environ() {
		if !strings.HasPrefix(value, "CODENAME_") {
			command.Env = append(command.Env, value)
		}
	}
	command.Env = append(command.Env, env...)
	command.Stderr = stderr
	if err := command.Start(); err != nil {
		return nil, nil, err
	}
	return command.Process, command.Wait, nil
}

const webhookPeerImage = "docker.io/library/postgres:18.7@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328"

// RunFixtureWebhookPeer runs the cross-UID IPC peer in a networkless container.
func RunFixtureWebhookPeer(ctx context.Context, shared string, uid int, payload []byte) ([]byte, error) {
	binary, err := os.Executable()
	if err != nil {
		return nil, err
	}
	args := []string{"run", "--rm", "--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "-i",
		"--name", "cn-r4d-intake-" + strings.ToLower(rand.Text()),
		"--user", strconv.Itoa(uid) + ":" + strconv.Itoa(uid), "--group-add", strconv.Itoa(os.Getegid()),
		"--volume", shared + ":/fixture:ro", "--volume", binary + ":/probe:ro",
		"--env", "CN_R4D_API_PEER_UID=" + strconv.Itoa(os.Geteuid()), "--entrypoint", "/probe",
		webhookPeerImage, "-test.run=^TestGitHubWebhookPeer$", "-test.timeout=10s"}
	command, err := fixtureCommand(ctx, "docker", args)
	if err != nil {
		return nil, err
	}
	command.Stdin = bytes.NewReader(payload)
	return command.CombinedOutput()
}

func fixtureCommand(ctx context.Context, name string, args []string) (*exec.Cmd, error) {
	if !validArgs(args) {
		return nil, ErrArgs
	}
	path, err := exec.LookPath(name)
	if err != nil {
		return nil, err
	}
	executable, err := Approve(Policy{
		Path: path, Directory: filepath.Dir(path), Timeout: time.Minute, MaxOutput: 1 << 20,
		AllowArgs: func(candidate []string) bool { return slices.Equal(candidate, args) },
	})
	if err != nil || !executable.unchanged() {
		return nil, ErrPolicy
	}
	return executable.command(ctx, args), nil
}

//go:build integration

package execargv

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"maps"
	"net/netip"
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

// StartFixtureRole starts the built server in a control plane role for lifecycle tests.
// A measured role keeps the installed roles' Go runtime defaults.
func StartFixtureRole(ctx context.Context, binary, role string, env []string, stderr io.Writer, measured bool) (*os.Process, func() error, error) {
	if !filepath.IsAbs(binary) || filepath.Base(binary) != "codename-server" ||
		!slices.Contains([]string{"api", "worker", "gateway", "signer"}, role) {
		return nil, nil, ErrPolicy
	}
	command, err := fixtureCommand(ctx, binary, []string{"--role", role})
	if err != nil {
		return nil, nil, err
	}
	command.Env = fixtureRoleEnv(os.Environ(), env, measured)
	command.Stderr = stderr
	if err := command.Start(); err != nil {
		return nil, nil, err
	}
	return command.Process, command.Wait, nil
}

// The harness's CPU and GC settings may constrain the compiler and test
// runner, but not a measured role.
func fixtureRoleEnv(base, overrides []string, measured bool) []string {
	env := slices.DeleteFunc(slices.Clone(base), func(entry string) bool { return strings.HasPrefix(entry, "CODENAME_") })
	env = append(env, overrides...)
	if !measured {
		return env
	}
	return slices.DeleteFunc(env, func(entry string) bool {
		name, _, _ := strings.Cut(entry, "=")
		return name == "GOGC" || name == "GOMEMLIMIT" || name == "GOMAXPROCS"
	})
}

const webhookPeerImage = "docker.io/library/postgres:18.7@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328"

// FixtureDockerLabels identifies Docker resources owned by the current test process.
func FixtureDockerLabels() map[string]string {
	namespace, _ := os.Readlink("/proc/self/ns/pid")
	return map[string]string{
		"codename.example/fixture-project":       "codename-paas",
		"codename.example/fixture-owner-pid":     strconv.Itoa(os.Getpid()),
		"codename.example/fixture-created-at":    strconv.FormatInt(time.Now().Unix(), 10),
		"codename.example/fixture-pid-namespace": namespace,
	}
}

// FixtureDockerLabelArgs labels a Docker CLI container and its anonymous volume.
func FixtureDockerLabelArgs(volumeTarget string) []string {
	var args []string
	volume := "type=volume,dst=" + volumeTarget
	labels := FixtureDockerLabels()
	for _, key := range slices.Sorted(maps.Keys(labels)) {
		label := key + "=" + labels[key]
		args = append(args, "--label", label)
		volume += ",volume-label=" + label
	}
	return append(args, "--mount", volume)
}

func webhookDockerArgs(fixture string) []string {
	args := []string{"run", "--rm", "--network=none", "--label", "codename.example/fixture=" + fixture}
	return append(args, FixtureDockerLabelArgs("/var/lib/postgresql")...)
}

// RunFixtureWebhookPeer runs the cross-UID IPC peer in a networkless container.
func RunFixtureWebhookPeer(ctx context.Context, shared string, uid int, payload []byte) ([]byte, error) {
	binary, err := os.Executable()
	if err != nil {
		return nil, err
	}
	args := append(webhookDockerArgs("webhook-peer"), "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "-i",
		"--name", "cn-r4d-intake-"+strings.ToLower(rand.Text()),
		"--user", strconv.Itoa(uid)+":"+strconv.Itoa(uid), "--group-add", strconv.Itoa(os.Getegid()),
		"--volume", shared+":/fixture:ro", "--volume", binary+":/probe:ro",
		"--env", "CN_R4D_API_PEER_UID="+strconv.Itoa(os.Geteuid()), "--entrypoint", "/probe",
		webhookPeerImage, "-test.run=^TestGitHubWebhookPeer$", "-test.timeout=10s")
	command, err := fixtureCommand(ctx, "docker", args)
	if err != nil {
		return nil, err
	}
	command.Stdin = bytes.NewReader(payload)
	return command.CombinedOutput()
}

// StartFixtureWebhookVerifier starts the isolated worker-side webhook verifier.
func StartFixtureWebhookVerifier(ctx context.Context, directory string, uid int, org, version, key string) (string, error) {
	binary, err := os.Executable()
	if err != nil {
		return "", err
	}
	args := append(webhookDockerArgs("webhook-verifier"), "--detach", "--pull=never",
		"--env", "CN_R4D_VERIFY_API_UID="+strconv.Itoa(os.Geteuid()),
		"--env", "CN_R4D_VERIFY_ORG="+org, "--env", "CN_R4D_VERIFY_VERSION="+version,
		"--env", "CN_R4D_VERIFY_KEY="+key, "--volume", directory+":/verify", "--volume", binary+":/probe:ro",
		"--entrypoint", "/bin/sh", webhookPeerImage, "-ec",
		`chown "$1:$2" /verify; chmod 2750 /verify; exec gosu "$1:$2" /probe -test.run '^TestGitHubWebhookVerifyPeer$'`,
		"fixture", strconv.Itoa(uid), strconv.Itoa(os.Getegid()))
	command, err := fixtureCommand(ctx, "docker", args)
	if err != nil {
		return "", err
	}
	output, err := command.Output()
	return strings.TrimSpace(string(output)), err
}

// StopFixtureWebhookVerifier stops the named fixture using the returned container ID.
func StopFixtureWebhookVerifier(ctx context.Context, container string) error {
	if id, err := hex.DecodeString(container); err != nil || len(id) != 32 {
		return ErrArgs
	}
	command, err := fixtureCommand(ctx, "docker", []string{"stop", "--signal=SIGTERM", container})
	if err != nil {
		return err
	}
	return command.Run()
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
	if err != nil {
		return nil, err
	}
	if err := executable.checkUnchanged(); err != nil {
		return nil, err
	}
	return executable.command(ctx, args), nil
}

// RunProductFixtureGo runs the build and inspection actions used by product fixtures.
func RunProductFixtureGo(ctx context.Context, args ...string) ([]byte, error) {
	if len(args) < 2 || !slices.Contains([]string{"build", "test", "tool"}, args[0]) ||
		(args[0] == "tool" && args[1] != "nm") {
		return nil, ErrArgs
	}
	command, err := fixtureCommand(ctx, "go", args)
	if err != nil {
		return nil, err
	}
	command.Env = append(os.Environ(), "CGO_ENABLED=0")
	return command.CombinedOutput()
}

// PackProductFixtureVMState archives the state files used by VM enrollment.
func PackProductFixtureVMState(ctx context.Context, directory string) ([]byte, error) {
	command, err := fixtureCommand(ctx, "tar", []string{"-C", directory, "-cf", "-", "state", "session.json", "ca.pem"})
	if err != nil {
		return nil, err
	}
	return command.Output()
}

// StartProductFixtureVMSSH uses pinned host keys to reach a private fixture VM.
func StartProductFixtureVMSSH(ctx context.Context, address, key, knownHosts string, input io.Reader, output io.Writer, args ...string) (*os.Process, func() error, error) {
	ip, err := netip.ParseAddr(address)
	if err != nil || !ip.Is4() || !ip.IsPrivate() || ip.IsLoopback() || key == "" || knownHosts == "" || len(args) == 0 {
		return nil, nil, ErrArgs
	}
	options := []string{"-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile=" + knownHosts, "-i", key, "-l", "ubuntu", "--", address}
	command, err := fixtureCommand(ctx, "ssh", append(options, args...))
	if err != nil {
		return nil, nil, err
	}
	command.Stdin, command.Stdout, command.Stderr = input, output, output
	if err := command.Start(); err != nil {
		return nil, nil, err
	}
	return command.Process, command.Wait, nil
}

// RunProductFixtureDocker runs an operation on the product test's own role containers.
func RunProductFixtureDocker(ctx context.Context, args ...string) ([]byte, error) {
	command, err := productFixtureDockerCommand(ctx, args)
	if err != nil {
		return nil, err
	}
	return command.CombinedOutput()
}

// RunProductFixtureDockerStdout returns the container's stdout with diagnostics routed separately.
func RunProductFixtureDockerStdout(ctx context.Context, stderr io.Writer, args ...string) ([]byte, error) {
	command, err := productFixtureDockerCommand(ctx, args)
	if err != nil {
		return nil, err
	}
	command.Stderr = stderr
	return command.Output()
}

func productFixtureDockerCommand(ctx context.Context, args []string) (*exec.Cmd, error) {
	if len(args) < 2 || !slices.Contains([]string{"exec", "logs", "rm", "run", "stop"}, args[0]) {
		return nil, ErrArgs
	}
	return fixtureCommand(ctx, "docker", args)
}

// ProductFixtureReadOnlyMCP runs the built CLI with the documented alpha MCP toolset.
func ProductFixtureReadOnlyMCP(ctx context.Context, binary string, env []string) (*exec.Cmd, error) {
	if !filepath.IsAbs(binary) || filepath.Base(binary) != "codename" {
		return nil, ErrPolicy
	}
	command, err := fixtureCommand(ctx, binary, []string{"mcp", "serve", "--toolsets=read"})
	if err != nil {
		return nil, err
	}
	command.Env = append(os.Environ(), env...)
	return command, nil
}

// StartProductFixtureAgent starts the built agent for the product lifecycle tests.
func StartProductFixtureAgent(ctx context.Context, binary, gateway string, env []string, output io.Writer) (*os.Process, func() error, error) {
	if !strings.HasPrefix(gateway, "https://") {
		return nil, nil, ErrPolicy
	}
	return startProductFixtureAgent(ctx, binary, []string{"--gateway", gateway}, env, nil, output)
}

// StartProductFixtureEnrollment starts the built agent's enrollment command; the token reaches it on standard input only.
func StartProductFixtureEnrollment(ctx context.Context, binary string, env []string, token io.Reader, output io.Writer) (*os.Process, func() error, error) {
	return startProductFixtureAgent(ctx, binary, []string{"enroll"}, env, token, output)
}

func startProductFixtureAgent(ctx context.Context, binary string, args, env []string, input io.Reader, output io.Writer) (*os.Process, func() error, error) {
	if !filepath.IsAbs(binary) || filepath.Base(binary) != "codename-agent" {
		return nil, nil, ErrPolicy
	}
	command, err := fixtureCommand(ctx, binary, args)
	if err != nil {
		return nil, nil, err
	}
	command.Env = append(os.Environ(), env...)
	command.Stdin, command.Stdout, command.Stderr = input, output, output
	if err := command.Start(); err != nil {
		return nil, nil, err
	}
	return command.Process, command.Wait, nil
}

//go:build integration

package execargv

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
)

// The agent upgrade journey (test/integration/agentupgrade) drives a disposable systemd host through docker, reads the
// test machine's addresses and its route to the mirror address through ip, signs and verifies its run's blobs with the
// pinned cosign, and its test binary, running as the host's health program, reads the agent unit through systemctl.
// Each runs through fixtureCommand: the program resolves to a native executable in a trusted directory and the argv is
// the one approved here.

// RunAgentUpgradeFixtureDocker runs docker for the journey's own host image and container. It returns the combined
// output and the exit code; err reports only a command that could not run.
func RunAgentUpgradeFixtureDocker(ctx context.Context, stdin []byte, args ...string) ([]byte, int, error) {
	if len(args) < 2 || !slices.Contains([]string{"build", "exec", "image", "rm", "run"}, args[0]) {
		return nil, 0, ErrArgs
	}
	command, err := fixtureCommand(ctx, "docker", args)
	if err != nil {
		return nil, 0, err
	}
	if stdin != nil {
		command.Stdin = bytes.NewReader(stdin)
	}
	output, err := command.CombinedOutput()
	if exit, ok := errors.AsType[*exec.ExitError](err); ok {
		return output, exit.ExitCode(), nil
	}
	return output, 0, err
}

// RunAgentUpgradeFixtureIP reads the test machine's addresses (ip -o addr show) or its route to one address
// (ip route get <address>).
func RunAgentUpgradeFixtureIP(ctx context.Context, args ...string) ([]byte, error) {
	switch {
	case slices.Equal(args, []string{"-o", "addr", "show"}):
	case len(args) == 3 && args[0] == "route" && args[1] == "get" && validAddress(args[2]):
	default:
		return nil, ErrArgs
	}
	command, err := fixtureCommand(ctx, "ip", args)
	if err != nil {
		return nil, err
	}
	return command.Output()
}

func validAddress(address string) bool {
	_, err := netip.ParseAddr(address)
	return err == nil
}

// RunAgentUpgradeFixtureCosign runs the pinned cosign, named by its absolute path, in directory to generate a key pair,
// sign a blob or verify a blob, with an empty key password.
func RunAgentUpgradeFixtureCosign(ctx context.Context, cosign, directory string, args ...string) ([]byte, error) {
	if !absolute(cosign) || filepath.Base(cosign) != "cosign" || !absolute(directory) || len(args) == 0 ||
		!slices.Contains([]string{"generate-key-pair", "sign-blob", "verify-blob"}, args[0]) {
		return nil, ErrArgs
	}
	command, err := fixtureCommand(ctx, cosign, args)
	if err != nil {
		return nil, err
	}
	command.Dir = directory
	command.Env = append(os.Environ(), "COSIGN_PASSWORD=")
	return command.CombinedOutput()
}

// AgentUpgradeFixtureUnit reads the agent unit's ActiveState and MainPID on the journey's host. The health program
// runs with the product's empty environment, so systemctl is named by its path.
func AgentUpgradeFixtureUnit(ctx context.Context, unit string) ([]byte, error) {
	if unit != "codename-agent.service" {
		return nil, ErrArgs
	}
	command, err := fixtureCommand(ctx, "/usr/bin/systemctl", []string{"show", "-p", "ActiveState", "-p", "MainPID", unit})
	if err != nil {
		return nil, err
	}
	return command.Output()
}

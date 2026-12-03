package bootstrap

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/codename-dev/codename/internal/client/cli"
	"github.com/codename-dev/codename/internal/client/rest"
)

func (options Options) managementClient(ctx context.Context, ssh cli.SSHConnection, clientOptions rest.Options) (*rest.Client, func(), error) {
	return options.managementClientWithSSH(ctx, ssh, clientOptions, terminal(options.Stdout), rest.NewOverSSH)
}

func (options Options) managementClientWithSSH(ctx context.Context, ssh cli.SSHConnection, clientOptions rest.Options, terminalOutput bool,
	connect func(context.Context, rest.Options, rest.SSHOptions) (*rest.Client, func(), error),
) (*rest.Client, func(), error) {
	if ssh.Endpoint == "" {
		return rest.New(clientOptions)
	}
	settings := rest.SSHOptions{
		Endpoint: ssh.Endpoint, IdentityPath: ssh.IdentityPath, AgentSocket: options.Getenv("SSH_AUTH_SOCK"),
		KnownHostDir: options.ConfigDir, Fingerprint: ssh.Fingerprint, RemotePort: ssh.RemotePort,
	}
	if canConfirmSSH(ssh, terminalOutput) {
		settings.ConfirmHost = options.confirmSSHHost
	}
	return connect(ctx, clientOptions, settings)
}

func (options Options) confirmSSHHost(ctx context.Context, address, fingerprint string) bool {
	if ctx.Err() != nil {
		return false
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return false
	}
	defer func() { _ = tty.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = tty.Close() })
	defer stop()
	_, err = fmt.Fprintf(tty, "%s\n%s  %s\n> ", options.text("ssh.confirm"), address, fingerprint)
	if err != nil {
		return false
	}
	input, err := bufio.NewReader(io.LimitReader(tty, 80)).ReadString('\n')
	return confirmedFingerprint(input, fingerprint, err)
}

func canConfirmSSH(ssh cli.SSHConnection, terminalOutput bool) bool {
	return !ssh.NonInteractive && terminalOutput
}

func confirmedFingerprint(input, fingerprint string, err error) bool {
	return err == nil && strings.TrimSuffix(strings.TrimSuffix(input, "\n"), "\r") == fingerprint
}

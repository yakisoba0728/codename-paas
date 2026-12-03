package cli

import (
	"errors"

	"github.com/codename-dev/codename/internal/client/rest"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/spf13/cobra"
)

func (s *session) addSSHFlags(cmd *cobra.Command) {
	cmd.Flags().String("ssh", "", s.t("ssh.endpoint"))
	cmd.Flags().String("ssh-identity", "", s.t("ssh.identity"))
	cmd.Flags().String("ssh-remote-port", "", s.t("ssh.remote-port"))
	cmd.Flags().String("ssh-fingerprint", "", s.t("ssh.fingerprint"))
}

func (s *session) loginConnection(cmd *cobra.Command, saved SavedContext, scopes map[string]string, accept string) (Connection, error) {
	link, err := s.target(saved, scopes, accept)
	if err != nil {
		return Connection{}, err
	}
	flags := cmd.Flags()
	host, _ := flags.GetString("ssh")
	identity, _ := flags.GetString("ssh-identity")
	fingerprint, _ := flags.GetString("ssh-fingerprint")
	port, _ := flags.GetString("ssh-remote-port")
	if host == "" && (flags.Changed("ssh") || flags.Changed("ssh-identity") || flags.Changed("ssh-fingerprint") || flags.Changed("ssh-remote-port")) {
		return Connection{}, issue(errcode.CLI001, "required", "--ssh")
	}
	if host != "" {
		link.SSH = SSHConnection{Endpoint: host, IdentityPath: identity, Fingerprint: fingerprint, RemotePort: port, NonInteractive: link.SSH.NonInteractive}
	}
	return link, nil
}

func cliConnectionError(err error) error {
	var mismatch *rest.HostPinMismatch
	switch {
	case errors.As(err, &mismatch):
		return issue(errcode.AUTH001, "ssh.host-key-changed", mismatch.Error())
	case errors.Is(err, rest.ErrSSHHostKey):
		return issue(errcode.AUTH001, "ssh.host-key", "")
	case errors.Is(err, rest.ErrSSHOptions):
		return issue(errcode.CLI001, "ssh.options", "")
	default:
		return issue(errcode.PLATFORM001, "connection", "")
	}
}

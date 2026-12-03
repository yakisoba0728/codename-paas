package rest

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/platform/validate"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

var (
	ErrSSHOptions = errors.New("invalid SSH destination or credential settings")
	ErrSSHHostKey = errors.New("SSH host key was not verified")
	ErrSSH        = errors.New("SSH forwarding failed")
	sshUser       = regexp.MustCompile(`^[a-zA-Z0-9_.-]+$`)
)

type SSHOptions struct {
	Endpoint, IdentityPath, AgentSocket   string
	KnownHostDir, Fingerprint, RemotePort string
	ConfirmHost                           func(context.Context, string, string) bool
}

// NewOverSSH forwards to the control plane's loopback listener. The HTTP
// transport keeps the configured HTTPS origin for Host, SNI and certificate verification.
func NewOverSSH(ctx context.Context, options Options, settings SSHOptions) (*Client, func(), error) {
	origin, err := Origin(options.Server)
	if err != nil || !strings.HasPrefix(origin, "https://") {
		return nil, nil, ErrOrigin
	}
	dest, err := url.Parse(origin)
	if err != nil {
		return nil, nil, ErrOrigin
	}
	port := settings.RemotePort
	if port == "" {
		port = dest.Port()
	}
	if port == "" {
		port = "443"
	}
	if _, err := validate.Port(port); err != nil {
		return nil, nil, ErrSSHOptions
	}
	client, err := connectSSH(ctx, settings)
	if err != nil {
		return nil, nil, err
	}
	target := net.JoinHostPort("127.0.0.1", port)
	stop := context.AfterFunc(ctx, func() { _ = client.Close() })
	api, closeIdle, err := newClient(options, func(ctx context.Context, _, _ string) (net.Conn, error) {
		return client.DialContext(ctx, "tcp", target)
	})
	if err != nil {
		stop()
		_ = client.Close()
		return nil, nil, err
	}
	return api, func() { stop(); closeIdle(); _ = client.Close() }, nil
}

func parseSSHHost(endpoint string) (user, address string, err error) {
	user, host, ok := strings.Cut(endpoint, "@")
	if !ok || !sshUser.MatchString(user) || host == "" {
		return "", "", ErrSSHOptions
	}
	port := "22"
	switch {
	case strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]"):
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	case strings.Contains(host, ":"):
		host, port, err = net.SplitHostPort(host)
		if err != nil {
			return "", "", ErrSSHOptions
		}
	}
	if _, err := validate.Port(port); err != nil {
		return "", "", ErrSSHOptions
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.Zone() == "" {
		host = ip.String()
	} else {
		host, err = validate.DNSName(host)
		if err != nil {
			return "", "", ErrSSHOptions
		}
	}
	return user, net.JoinHostPort(host, port), nil
}

func sshAuth(ctx context.Context, settings SSHOptions) (ssh.AuthMethod, func(), error) {
	if settings.IdentityPath != "" {
		signer, err := sshIdentity(settings.IdentityPath)
		if err != nil {
			return nil, nil, err
		}
		return ssh.PublicKeys(signer), func() {}, nil
	}
	if settings.AgentSocket == "" {
		return nil, nil, ErrSSHOptions
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	socket, err := dialer.DialContext(ctx, "unix", settings.AgentSocket)
	if err != nil {
		return nil, nil, ErrSSH
	}
	_ = socket.SetDeadline(time.Now().Add(time.Minute))
	return ssh.PublicKeysCallback(agent.NewClient(socket).Signers), func() { _ = socket.Close() }, nil
}

func connectSSH(ctx context.Context, settings SSHOptions) (*ssh.Client, error) {
	user, address, err := parseSSHHost(settings.Endpoint)
	if err != nil || settings.Fingerprint != "" && !validSSHFingerprint(settings.Fingerprint) {
		return nil, ErrSSHOptions
	}
	auth, closeAuth, err := sshAuth(ctx, settings)
	if err != nil {
		return nil, err
	}
	defer closeAuth()
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, ErrSSH
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(time.Minute))
	if prompt := settings.ConfirmHost; prompt != nil {
		settings.ConfirmHost = func(ctx context.Context, address, fingerprint string) bool {
			_ = conn.SetDeadline(time.Time{})
			ok := prompt(ctx, address, fingerprint)
			_ = conn.SetDeadline(time.Now().Add(time.Minute))
			return ok
		}
	}
	config := &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{auth}, HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
		return verifySSHHost(ctx, settings, address, ssh.FingerprintSHA256(key))
	}}
	connection, channels, requests, err := ssh.NewClientConn(conn, address, config)
	if err != nil {
		_ = conn.Close()
		if errors.Is(err, ErrSSHHostKey) {
			return nil, err
		}
		return nil, ErrSSH
	}
	_ = conn.SetDeadline(time.Time{})
	return ssh.NewClient(connection, channels, requests), nil
}

package rest

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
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
	Endpoint, IdentityPath, AgentSocket string
	KnownHostDir, Fingerprint           string
	ConfirmHost                         func(context.Context, string, string) bool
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
	port := dest.Port()
	if port == "" {
		port = "443"
	}
	tunnel, err := openSSHForward(ctx, settings, net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		return nil, nil, err
	}
	api, closeIdle, err := newClient(options, tunnel.listener.Addr().String())
	if err != nil {
		tunnel.close()
		return nil, nil, err
	}
	return api, func() {
		closeIdle()
		tunnel.close()
	}, nil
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
	config := &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{auth}, HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
		return verifySSHHost(ctx, settings, address, ssh.FingerprintSHA256(key))
	}}
	connection, channels, requests, err := ssh.NewClientConn(conn, address, config)
	if err != nil {
		_ = conn.Close()
		if errors.Is(err, ErrSSHHostKey) {
			return nil, ErrSSHHostKey
		}
		return nil, ErrSSH
	}
	_ = conn.SetDeadline(time.Time{})
	return ssh.NewClient(connection, channels, requests), nil
}

type sshForward struct {
	listener net.Listener
	client   *ssh.Client
	cancel   context.CancelFunc
	done     chan struct{}
}

func openSSHForward(parent context.Context, settings SSHOptions, target string) (*sshForward, error) {
	client, err := connectSSH(parent, settings)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", "127.0.0.1:0")
	if err != nil {
		cancel()
		_ = client.Close()
		return nil, ErrSSH
	}
	forward := &sshForward{listener: listener, client: client, cancel: cancel, done: make(chan struct{})}
	go forward.serve(ctx, target)
	return forward, nil
}

func (forward *sshForward) close() {
	forward.cancel()
	<-forward.done
}

func (forward *sshForward) serve(ctx context.Context, target string) {
	defer close(forward.done)
	stop := context.AfterFunc(ctx, func() { _ = forward.listener.Close() })
	defer stop()
	var active sync.WaitGroup
	for {
		conn, err := forward.listener.Accept()
		if err != nil {
			break
		}
		active.Go(func() { forward.relay(ctx, conn, target) })
	}
	forward.cancel()
	_ = forward.listener.Close()
	_ = forward.client.Close()
	active.Wait()
}

func (forward *sshForward) relay(ctx context.Context, conn net.Conn, target string) {
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	remote, err := forward.client.DialContext(ctx, "tcp", target)
	if err != nil {
		return
	}
	defer func() { _ = remote.Close() }()
	done := make(chan struct{})
	go func() {
		defer close(done)
		copySSH(conn, remote)
	}()
	copySSH(remote, conn)
	<-done
}

func copySSH(dst io.Writer, src io.Reader) {
	_, _ = io.Copy(dst, src)
	if half, ok := dst.(interface{ CloseWrite() error }); ok {
		_ = half.CloseWrite()
	}
}

package rest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestHTTPSOverSSHVerifiesBothIdentities(t *testing.T) {
	var calls atomic.Int32
	https := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, port, _ := net.SplitHostPort(r.Host)
		if r.Host != net.JoinHostPort("example.com", port) || r.TLS.ServerName != "example.com" || r.Header.Get("Authorization") != "" {
			t.Errorf("management origin or credential boundary was lost")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(https.Close)
	target, _ := url.Parse(https.URL)
	fixture := newSSHFixture(t, target.Host)
	settings := fixture.settings
	options := Options{Server: "https://" + net.JoinHostPort("example.com", target.Port()), CAPEM: certificatePEM(https.Certificate())}
	if _, _, err := NewOverSSH(t.Context(), options, settings); !errors.Is(err, ErrSSHHostKey) {
		t.Fatalf("first connection without trust = %v", err)
	}
	settings.ConfirmHost = func(_ context.Context, address, fingerprint string) bool {
		return address == fixture.address && fingerprint == fixture.fingerprint
	}
	runSSHHTTPS(t, options, settings, true)
	settings.ConfirmHost = nil
	runSSHHTTPS(t, options, settings, true)
	options.Server = "https://" + net.JoinHostPort("different.invalid", target.Port())
	runSSHHTTPS(t, options, settings, false)
	if calls.Load() != 2 {
		t.Fatalf("HTTPS requests = %d, want 2", calls.Load())
	}
}

func runSSHHTTPS(t *testing.T, options Options, settings SSHOptions, success bool) {
	t.Helper()
	api, closeClient, err := NewOverSSH(t.Context(), options, settings)
	if err != nil {
		t.Fatal(err)
	}
	defer closeClient()
	response, err := api.GetAccess(t.Context(), nil)
	if response != nil {
		_ = response.Body.Close()
	}
	if success {
		if err != nil || response.StatusCode != http.StatusNoContent {
			t.Fatalf("HTTPS request through SSH failed: %v", err)
		}
	} else if !errors.Is(err, ErrConnection) {
		t.Fatalf("certificate hostname failure = %v", err)
	}
}

func TestSSHHostPinRejectsReplacement(t *testing.T) {
	fixture := newSSHFixture(t, "")
	settings := fixture.settings
	settings.Fingerprint = fixture.fingerprint
	if err := verifySSHHost(t.Context(), settings, fixture.address, fixture.fingerprint); err != nil {
		t.Fatal(err)
	}
	_, replacement := fixtureKey(t)
	settings.Fingerprint = ssh.FingerprintSHA256(replacement.PublicKey())
	settings.ConfirmHost = func(context.Context, string, string) bool {
		t.Error("an existing pin must never ask to trust a replacement")
		return true
	}
	if err := verifySSHHost(t.Context(), settings, fixture.address, settings.Fingerprint); !errors.Is(err, ErrSSHHostKey) {
		t.Fatalf("changed host key was accepted: %v", err)
	}
}

func TestSSHForwardClosesLoopbackListener(t *testing.T) {
	fixture := newSSHFixture(t, "")
	settings := fixture.settings
	settings.Fingerprint = fixture.fingerprint
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	forward, err := openSSHForward(ctx, settings, "127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(forward.close)
	address := forward.listener.Addr().(*net.TCPAddr)
	if address.IP.String() != "127.0.0.1" || address.Port == 0 {
		t.Fatalf("incorrect local listener: %s", address)
	}
	cancel()
	<-forward.done
	conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(t.Context(), "tcp4", address.String())
	if err == nil {
		_ = conn.Close()
		t.Fatal("SSH forwarding listener survived cancellation")
	}
}

func TestSSHForwardClosesSessionWhenListenerStops(t *testing.T) {
	fixture := newSSHFixture(t, "")
	settings := fixture.settings
	settings.Fingerprint = fixture.fingerprint
	forward, err := openSSHForward(t.Context(), settings, "127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(forward.close)
	if err := forward.listener.Close(); err != nil {
		t.Fatal(err)
	}
	<-forward.done
	closed := make(chan struct{})
	go func() {
		_ = forward.client.Wait()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("SSH session survived listener exit")
	}
}

type sshFixture struct {
	address, fingerprint string
	settings             SSHOptions
}

func fixtureKey(t *testing.T) (ed25519.PrivateKey, ssh.Signer) {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return private, signer
}

func newSSHFixture(t *testing.T, target string) sshFixture {
	t.Helper()
	private, client := fixtureKey(t)
	_, host := fixtureKey(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "identity")
	block, err := ssh.MarshalPrivateKey(private, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	config := &ssh.ServerConfig{PublicKeyCallback: func(meta ssh.ConnMetadata, presented ssh.PublicKey) (*ssh.Permissions, error) {
		if meta.User() != "operator" || !bytes.Equal(client.PublicKey().Marshal(), presented.Marshal()) {
			return nil, errors.New("invalid fixture SSH identity")
		}
		return nil, nil
	}}
	config.AddHostKey(host)
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go acceptFixtureSSH(t.Context(), listener, config, target)
	address := listener.Addr().String()
	return sshFixture{
		address: address, fingerprint: ssh.FingerprintSHA256(host.PublicKey()),
		settings: SSHOptions{Endpoint: "operator@" + address, IdentityPath: path, KnownHostDir: dir},
	}
}

func acceptFixtureSSH(ctx context.Context, listener net.Listener, config *ssh.ServerConfig, target string) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go serveFixtureSSH(ctx, conn, config, target)
	}
}

func serveFixtureSSH(ctx context.Context, conn net.Conn, config *ssh.ServerConfig, target string) {
	defer func() { _ = conn.Close() }()
	server, channels, requests, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return
	}
	defer func() { _ = server.Close() }()
	go ssh.DiscardRequests(requests)
	for channel := range channels {
		go fixtureDirectTCP(ctx, channel, target)
	}
}

func fixtureDirectTCP(ctx context.Context, request ssh.NewChannel, target string) {
	var args struct {
		Host   string
		Port   uint32
		Origin string
		Source uint32
	}
	if request.ChannelType() != "direct-tcpip" || ssh.Unmarshal(request.ExtraData(), &args) != nil ||
		net.JoinHostPort(args.Host, strconv.FormatUint(uint64(args.Port), 10)) != target {
		_ = request.Reject(ssh.Prohibited, "unexpected target")
		return
	}
	conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp4", target)
	if err != nil {
		_ = request.Reject(ssh.ConnectionFailed, "fixture connection failed")
		return
	}
	defer func() { _ = conn.Close() }()
	channel, requests, err := request.Accept()
	if err != nil {
		return
	}
	defer func() { _ = channel.Close() }()
	go ssh.DiscardRequests(requests)
	// The fixture uses the same half-close semantics as direct-tcpip.
	done := make(chan struct{})
	go func() { copySSH(conn, channel); close(done) }()
	copySSH(channel, conn)
	<-done
}

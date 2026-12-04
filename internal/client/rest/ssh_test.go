package rest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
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

	"github.com/codename-dev/codename/internal/transport/egress/management"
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

func TestSSHHostParsingBindsUserAndCanonicalAddress(t *testing.T) {
	for _, check := range []struct {
		input   string
		address string
	}{
		{"operator@host.example.test", "host.example.test:22"},
		{"operator@[2001:db8::1]", "[2001:db8::1]:22"},
		{"operator@[2001:db8::1]:2222", "[2001:db8::1]:2222"},
		{"operator@host.example.test:0", ""},
		{"operator@host.example.test:invalid", ""},
		{"operator@invalid host", ""},
		{"@host.example.test", ""},
	} {
		user, address, err := parseSSHHost(check.input)
		if check.address == "" {
			if !errors.Is(err, ErrSSHOptions) || user != "" || address != "" {
				t.Fatalf("SSH endpoint %q: user=%q address=%q error=%v, want denial", check.input, user, address, err)
			}
		} else if err != nil || user != "operator" || address != check.address {
			t.Fatalf("SSH endpoint %q: user=%q address=%q error=%v", check.input, user, address, err)
		}
	}
}

func TestSSHIdentityRequiresABoundedPrivateRegularFile(t *testing.T) {
	dir := t.TempDir()
	large := filepath.Join(dir, "oversized")
	if err := os.WriteFile(large, make([]byte, 64<<10+1), 0o600); err != nil {
		t.Fatal(err)
	}
	corrupt := filepath.Join(dir, "malformed")
	if err := os.WriteFile(corrupt, []byte("invalid SSH key"), 0o600); err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(dir, "link")
	if err := os.Symlink(corrupt, linked); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"", dir + string(os.PathSeparator), filepath.Join(dir, "missing"), linked, large, corrupt} {
		if signer, err := sshIdentity(path); !errors.Is(err, ErrSSHOptions) || signer != nil {
			t.Fatalf("SSH identity %q returned a signer or unexpected error: %v", filepath.Base(path), err)
		}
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
	dialCtx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	conn, err := management.DialContext(dialCtx, "tcp", target)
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

func copySSH(dst io.Writer, src io.Reader) {
	_, _ = io.Copy(dst, src)
	if half, ok := dst.(interface{ CloseWrite() error }); ok {
		_ = half.CloseWrite()
	}
}

func TestSSHFirstConnectionRejectsDifferentExplicitFingerprint(t *testing.T) {
	fixture := newSSHFixture(t, "")
	_, other := fixtureKey(t)
	settings := fixture.settings
	settings.Fingerprint = ssh.FingerprintSHA256(other.PublicKey())
	client, err := connectSSH(t.Context(), settings)
	if client != nil {
		_ = client.Close()
	}
	if !errors.Is(err, ErrSSHHostKey) {
		t.Fatalf("first connection with a different pin: %v", err)
	}
}

func TestSSHPinsRejectUnsafeDirectoriesAndFiles(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode os.FileMode
		dir  bool
	}{
		{"writable directory", 0o770, true}, {"public pin", 0o644, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newSSHFixture(t, "")
			settings := fixture.settings
			settings.Fingerprint = fixture.fingerprint
			if err := verifySSHHost(t.Context(), settings, fixture.address, fixture.fingerprint); err != nil {
				t.Fatal(err)
			}
			path := settings.KnownHostDir
			if !tc.dir {
				path = filepath.Join(path, fmt.Sprintf("ssh-host-%x", sha256.Sum256([]byte(fixture.address))))
			}
			if err := os.Chmod(path, tc.mode); err != nil {
				t.Fatal(err)
			}
			if err := verifySSHHost(t.Context(), settings, fixture.address, fixture.fingerprint); !errors.Is(err, ErrSSHHostKey) {
				t.Fatalf("unsafe pin accepted: %v", err)
			}
		})
	}
}

func TestSSHIdentityRejectsPublicFile(t *testing.T) {
	fixture := newSSHFixture(t, "")
	if err := os.Chmod(fixture.settings.IdentityPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := sshIdentity(fixture.settings.IdentityPath); !errors.Is(err, ErrSSHOptions) {
		t.Fatalf("public identity accepted: %v", err)
	}
}

func TestSSHIdentityRejectsTrailingSeparator(t *testing.T) {
	fixture := newSSHFixture(t, "")
	path := fixture.settings.IdentityPath
	data, err := sshIdentity(path)
	if err != nil || data == nil {
		t.Fatalf("invalid fixture identity: %v", err)
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	key, err := root.ReadFile(filepath.Base(path))
	if err != nil {
		t.Fatal(err)
	}
	if err := root.Remove(filepath.Base(path)); err != nil {
		t.Fatal(err)
	}
	if err := root.Mkdir(filepath.Base(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile(filepath.Join(filepath.Base(path), filepath.Base(path)), key, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := sshIdentity(path + string(os.PathSeparator)); err == nil {
		t.Fatal("directory path selected a same-named SSH key inside it")
	}
}

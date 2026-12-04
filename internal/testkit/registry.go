//go:build integration

package testkit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	"github.com/testcontainers/testcontainers-go"
)

const authenticatedRegistryImage = "docker.io/library/registry:3@sha256:82f6ff4a7f982960c8aa51617fea3aabc485df6e55cce80d22deb1de36f1bc3c"
const registryFixturePassword = "cn-fixture-password"
const registryFixtureHTPasswd = "fixture:$2b$04$abcdefghijklmnopqrstuu8cc6.cIpL7w8u570L2R7OaLzt3l/9Dm\n"

// AuthenticatedRegistry starts a loopback-only distribution fixture and returns its URL and password.
func AuthenticatedRegistry(t testing.TB) (baseURL, password string) {
	// The precomputed bcrypt entry is only used by this disposable registry.
	t.Helper()
	run := newLiveRun(t, "CODENAME_TEST_PRIVATE_REGISTRY")
	lab, err := newDockerRun(run)
	if err != nil {
		t.Fatal(err)
	}
	port, err := network.ParsePort("5000/tcp")
	if err != nil {
		t.Fatal(err)
	}
	node, err := lab.start(testcontainers.ContainerRequest{
		Name: lab.name + "-registry", Image: authenticatedRegistryImage,
		Env: map[string]string{"REGISTRY_AUTH": "htpasswd", "REGISTRY_AUTH_HTPASSWD_PATH": "/auth/htpasswd",
			"REGISTRY_AUTH_HTPASSWD_REALM": "fixture", "REGISTRY_LOG_ACCESSLOG_DISABLED": "true"},
		Files:        []testcontainers.ContainerFile{{Reader: bytes.NewBufferString(registryFixtureHTPasswd), ContainerFilePath: "/auth/htpasswd", FileMode: 0o400}},
		ExposedPorts: []string{"5000/tcp"},
		HostConfigModifier: func(config *container.HostConfig) {
			config.PortBindings = network.PortMap{port: {{HostIP: netip.AddrFrom4([4]byte{127, 0, 0, 1})}}}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ports, err := node.Ports(run.ctx)
	if err != nil {
		t.Fatal(err)
	}
	bindings := ports[port]
	if len(bindings) != 1 || bindings[0].HostIP.String() != "127.0.0.1" || bindings[0].HostPort == "" {
		t.Fatal("registry must have a loopback port binding")
	}
	return "http://" + net.JoinHostPort("127.0.0.1", bindings[0].HostPort), registryFixturePassword
}

// TLSRegistry starts a real registry reachable only from this disposable nested daemon.
func (node DinDNode) TLSRegistry(t testing.TB, ctx context.Context) (host, credential string) {
	t.Helper()
	const address = "127.0.0.1:5050"
	pinned := strings.Replace(authenticatedRegistryImage, ":3@", "@", 1)
	if err := node.LoadPinnedImage(ctx, pinned); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(keyDER)
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	defer clear(key)
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	const trust = "/etc/docker/certs.d/" + address
	if _, err := node.exec(ctx, "mkdir", "-p", "/run/codename-registry", trust); err != nil {
		t.Fatal(err)
	}
	for _, f := range []struct {
		path string
		data []byte
	}{
		{"/run/codename-registry/key.pem", key},
		{"/run/codename-registry/cert.pem", cert},
		{"/run/codename-registry/htpasswd", []byte(registryFixtureHTPasswd)},
		{trust + "/ca.crt", cert},
	} {
		if err := node.node.CopyToContainer(ctx, f.data, f.path, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := node.Docker(ctx, "run", "--detach", "--name", node.Name+"-tls-registry",
		"--publish", address+":5000", "--volume", "/run/codename-registry:/run/codename-registry:ro",
		"--env", "REGISTRY_HTTP_TLS_CERTIFICATE=/run/codename-registry/cert.pem",
		"--env", "REGISTRY_HTTP_TLS_KEY=/run/codename-registry/key.pem",
		"--env", "REGISTRY_AUTH=htpasswd", "--env", "REGISTRY_AUTH_HTPASSWD_PATH=/run/codename-registry/htpasswd",
		"--env", "REGISTRY_AUTH_HTPASSWD_REALM=fixture", "--env", "REGISTRY_LOG_ACCESSLOG_DISABLED=true", pinned); err != nil {
		t.Fatal(err)
	}
	return address, "fixture:" + registryFixturePassword
}

//go:build integration

package testkit

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/network"
	"github.com/testcontainers/testcontainers-go"
)

const AuthenticatedRegistryImage = "docker.io/library/registry:3@sha256:82f6ff4a7f982960c8aa51617fea3aabc485df6e55cce80d22deb1de36f1bc3c"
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
		Name: lab.name + "-registry", Image: AuthenticatedRegistryImage,
		Env: map[string]string{"REGISTRY_AUTH": "htpasswd", "REGISTRY_AUTH_HTPASSWD_PATH": "/auth/htpasswd",
			"REGISTRY_AUTH_HTPASSWD_REALM": "fixture", "REGISTRY_LOG_ACCESSLOG_DISABLED": "true"},
		Files:        []testcontainers.ContainerFile{{Reader: bytes.NewBufferString(registryFixtureHTPasswd), ContainerFilePath: "/auth/htpasswd", FileMode: 0o400}},
		ExposedPorts: []string{"5000/tcp"},
		HostConfigModifier: func(config *container.HostConfig) {
			config.Mounts = []mount.Mount{lab.anonymousVolume("/var/lib/registry")}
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

const privateRepository = "fixture/private"
const registryTokenService = "codename-test-registry"

type TLSRegistryFixture struct {
	Host, NestedHost, PullToken, PushToken string
	CA                                     []byte
}

// TLSRegistry starts a real registry on the private DinD bridge.
func (node DinDNode) TLSRegistry(t testing.TB, ctx context.Context) TLSRegistryFixture {
	t.Helper()
	const inside = "127.0.0.1:5050"
	pinned := strings.Replace(AuthenticatedRegistryImage, ":3@", "@", 1)
	if err := node.LoadPinnedImage(ctx, pinned); err != nil {
		t.Fatal(err)
	}
	state, err := node.node.Inspect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	network := state.NetworkSettings.Networks[node.Name+"-net"]
	if network == nil || !network.IPAddress.Is4() {
		t.Fatal("registry needs an address on the private DinD network")
	}
	private, cert, der := registryCertificate(t, net.IP(network.IPAddress.AsSlice()))
	node.installRegistryCertificate(t, ctx, inside, private, cert)
	node.runRegistry(t, ctx, pinned, node.Name+"-tls-registry", "5050",
		"REGISTRY_AUTH=token", "REGISTRY_AUTH_TOKEN_REALM=https://127.0.0.1:5051/token",
		"REGISTRY_AUTH_TOKEN_SERVICE="+registryTokenService, "REGISTRY_AUTH_TOKEN_ISSUER="+registryTokenService,
		"REGISTRY_AUTH_TOKEN_ROOTCERTBUNDLE=/run/codename-registry/cert.pem", "REGISTRY_LOG_ACCESSLOG_DISABLED=true")
	return TLSRegistryFixture{Host: net.JoinHostPort(network.IPAddress.String(), "5050"), NestedHost: inside,
		PullToken: registryToken(t, private, der, []string{"pull"}),
		PushToken: registryToken(t, private, der, []string{"pull", "push"}), CA: cert}
}

func registryCertificate(t testing.TB, address net.IP) (*ecdsa.PrivateKey, []byte, []byte) {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1), address}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &private.PublicKey, private)
	if err != nil {
		t.Fatal(err)
	}
	return private, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), der
}

func (node DinDNode) installRegistryCertificate(t testing.TB, ctx context.Context, address string, private *ecdsa.PrivateKey, cert []byte) {
	t.Helper()
	keyDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(keyDER)
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	defer clear(key)
	trust := "/etc/docker/certs.d/" + address
	if _, err := node.exec(ctx, "mkdir", "-p", "/run/codename-registry", trust); err != nil {
		t.Fatal(err)
	}
	for _, f := range []struct {
		path string
		data []byte
	}{
		{"/run/codename-registry/key.pem", key},
		{"/run/codename-registry/cert.pem", cert},
		{trust + "/ca.crt", cert},
	} {
		if err := node.node.CopyToContainer(ctx, f.data, f.path, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func (node DinDNode) runRegistry(t testing.TB, ctx context.Context, pinned, name, address string, environment ...string) {
	t.Helper()
	args := []string{"run", "--detach", "--name", name, "--publish", address + ":5000",
		"--volume", "/run/codename-registry:/run/codename-registry:ro",
		"--env", "REGISTRY_HTTP_TLS_CERTIFICATE=/run/codename-registry/cert.pem",
		"--env", "REGISTRY_HTTP_TLS_KEY=/run/codename-registry/key.pem"}
	args = append(args, execargv.FixtureDockerLabelArgs("/var/lib/registry")...)
	for _, variable := range environment {
		args = append(args, "--env", variable)
	}
	if _, err := node.Docker(ctx, append(args, pinned)...); err != nil {
		t.Fatal(err)
	}
}

func registryToken(t testing.TB, private *ecdsa.PrivateKey, cert []byte, actions []string) string {
	t.Helper()
	now := time.Now()
	header, err := json.Marshal(map[string]any{"alg": "ES256", "x5c": []string{base64.StdEncoding.EncodeToString(cert)}})
	if err != nil {
		t.Fatal(err)
	}
	claims, err := json.Marshal(map[string]any{
		"iss": registryTokenService, "sub": "fixture", "aud": registryTokenService,
		"iat": now.Unix(), "nbf": now.Add(-time.Minute).Unix(), "exp": now.Add(10 * time.Minute).Unix(),
		"access": []map[string]any{{"type": "repository", "name": privateRepository, "actions": actions}},
	})
	if err != nil {
		t.Fatal(err)
	}
	message := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(message))
	r, s, err := ecdsa.Sign(rand.Reader, private, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	var signature [64]byte
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return message + "." + base64.RawURLEncoding.EncodeToString(signature[:])
}

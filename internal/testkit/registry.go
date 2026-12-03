//go:build integration

package testkit

import (
	"bytes"
	"net"
	"net/netip"
	"testing"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	"github.com/testcontainers/testcontainers-go"
)

const AuthenticatedRegistryImage = "docker.io/library/registry:3@sha256:82f6ff4a7f982960c8aa51617fea3aabc485df6e55cce80d22deb1de36f1bc3c"

// AuthenticatedRegistry starts a loopback-only distribution fixture and returns its URL and password.
func AuthenticatedRegistry(t testing.TB) (baseURL, password string) {
	// The precomputed bcrypt entry is only used by this disposable registry.
	const fixturePassword = "cn-fixture-password"
	const htpasswd = "fixture:$2b$04$abcdefghijklmnopqrstuu8cc6.cIpL7w8u570L2R7OaLzt3l/9Dm\n"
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
		Files:        []testcontainers.ContainerFile{{Reader: bytes.NewBufferString(htpasswd), ContainerFilePath: "/auth/htpasswd", FileMode: 0o400}},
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
	return "http://" + net.JoinHostPort("127.0.0.1", bindings[0].HostPort), fixturePassword
}

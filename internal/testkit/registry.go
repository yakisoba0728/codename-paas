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

const authenticatedRegistryImage = "docker.io/library/registry:3@sha256:82f6ff4a7f982960c8aa51617fea3aabc485df6e55cce80d22deb1de36f1bc3c"

// AuthenticatedRegistry starts a loopback-only distribution fixture with a bcrypt htpasswd entry.
func AuthenticatedRegistry(t testing.TB, htpasswd []byte) string {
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
		Files:        []testcontainers.ContainerFile{{Reader: bytes.NewReader(htpasswd), ContainerFilePath: "/auth/htpasswd", FileMode: 0o400}},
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
	return "http://" + net.JoinHostPort("127.0.0.1", bindings[0].HostPort)
}

//go:build integration

package testkit

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/network"
	"github.com/testcontainers/testcontainers-go"
)

const postgresImage = "docker.io/library/postgres:18.7@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328"

// Postgres starts the pinned bundle and returns a short-lived loopback DSN.
func Postgres(t testing.TB) (context.Context, string) {
	t.Helper()
	return PostgresWithTimeout(t, liveTimeout)
}

// PostgresWithTimeout bounds provisioning and the test that uses the database.
func PostgresWithTimeout(t testing.TB, timeout time.Duration) (context.Context, string) {
	t.Helper()
	ctx, dsn, _ := postgresContainer(t, timeout)
	return ctx, dsn
}

// PostgresContainer also provides the isolated container for tests that run local root commands.
func PostgresContainer(t testing.TB) (context.Context, string, testcontainers.Container) {
	t.Helper()
	return postgresContainer(t, liveTimeout)
}

func postgresContainer(t testing.TB, timeout time.Duration) (context.Context, string, testcontainers.Container) {
	t.Helper()
	run := newLiveRunWithTimeout(t, "CODENAME_TEST_POSTGRES", timeout)
	lab, err := newDockerRun(run)
	if err != nil {
		t.Fatal(err)
	}
	dsn, node, err := lab.postgres()
	if err != nil {
		t.Fatal(err)
	}
	return run.ctx, dsn, node
}

func (lab dockerRun) postgres() (string, testcontainers.Container, error) {
	node, dsn, err := lab.postgresContainer("postgres", "", rand.Text(), nil, nil)
	if err != nil {
		return "", nil, err
	}
	err = lab.waitPostgres(dsn)
	return dsn, node, err
}

func (lab dockerRun) postgresContainer(name, networkName, password string, env map[string]string, entrypoint []string) (testcontainers.Container, string, error) {
	port, err := network.ParsePort("5432/tcp")
	if err != nil {
		return nil, "", err
	}
	volume, err := lab.volume(lab.name + "-" + name + "-data")
	if err != nil {
		return nil, "", err
	}
	if env == nil {
		env = make(map[string]string)
	}
	env["POSTGRES_PASSWORD"], env["POSTGRES_DB"] = password, "codename_test"
	request := testcontainers.ContainerRequest{
		Name: lab.name + "-" + name, Image: postgresImage, Env: env, Entrypoint: entrypoint,
		ExposedPorts: []string{"5432/tcp"},
		HostConfigModifier: func(config *container.HostConfig) {
			config.Mounts = []mount.Mount{{Type: mount.TypeVolume, Source: volume, Target: "/var/lib/postgresql"}}
			config.PortBindings = network.PortMap{port: {{HostIP: netip.AddrFrom4([4]byte{127, 0, 0, 1}), HostPort: ""}}}
		},
	}
	if networkName != "" {
		request.Networks = []string{networkName}
	}
	node, err := lab.start(request)
	if err != nil {
		return nil, "", err
	}
	address, err := postgresLoopbackAddress(lab.ctx, node)
	if err != nil {
		return nil, "", err
	}
	dsn := (&url.URL{
		Scheme: "postgres", Host: address,
		User: url.UserPassword("postgres", password), Path: "/codename_test",
		RawQuery: "sslmode=disable",
	}).String()
	return node, dsn, nil
}

func postgresLoopbackAddress(ctx context.Context, node testcontainers.Container) (string, error) {
	port, err := network.ParsePort("5432/tcp")
	if err != nil {
		return "", err
	}
	ports, err := node.Ports(ctx)
	if err != nil {
		return "", err
	}
	bindings := ports[port]
	if len(bindings) != 1 || bindings[0].HostIP.String() != "127.0.0.1" || bindings[0].HostPort == "" {
		return "", errors.New("PostgreSQL must have a loopback port binding")
	}
	return net.JoinHostPort("127.0.0.1", bindings[0].HostPort), nil
}

func (lab dockerRun) waitPostgres(dsn string) error {
	return waitReady(lab.ctx, func(ctx context.Context) error {
		connection, err := pgx.Connect(ctx, dsn)
		if err != nil {
			return err
		}
		return connection.Close(ctx)
	})
}

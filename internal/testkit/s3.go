//go:build integration

package testkit

import (
	"context"
	"crypto/rand"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/network"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const minioImage = "docker.io/pgsty/minio:RELEASE.2026-08-04T00-00-00Z@sha256:b6bfe7239bfc83fb90d31612d9704d86039dd714f7904b3f1ad68f211e602372"

func S3(t testing.TB, bucket string) (ctx context.Context, endpoint, accessKey, secretKey string) {
	t.Helper()
	run := newLiveRun(t, "CODENAME_TEST_S3")
	lab, err := newDockerRun(run)
	if err != nil {
		t.Fatal(err)
	}
	port, err := network.ParsePort("9000/tcp")
	if err != nil {
		t.Fatal(err)
	}
	accessKey, secretKey = rand.Text(), rand.Text()
	node, err := lab.start(testcontainers.ContainerRequest{
		Name: lab.name + "-minio", Image: minioImage,
		Cmd: []string{"server", "/data"},
		Env: map[string]string{
			"MINIO_ROOT_USER": accessKey, "MINIO_ROOT_PASSWORD": secretKey,
			"MC_HOST_fixture": "http://" + accessKey + ":" + secretKey + "@127.0.0.1:9000",
		},
		ExposedPorts: []string{port.String()},
		WaitingFor:   s3LoopbackWait{wait.ForHTTP("/minio/health/ready").WithPort(port.String()).WithStartupTimeout(45 * time.Second)},
		HostConfigModifier: func(config *container.HostConfig) {
			config.Mounts = []mount.Mount{lab.anonymousVolume("/data")}
			config.PortBindings = network.PortMap{port: {{HostIP: netip.AddrFrom4([4]byte{127, 0, 0, 1})}}}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ports, err := node.Ports(lab.ctx)
	if err != nil {
		t.Fatal(err)
	}
	bindings := ports[port]
	if len(bindings) != 1 || bindings[0].HostIP.String() != "127.0.0.1" || bindings[0].HostPort == "" {
		t.Fatal("S3 fixture must have a loopback port binding")
	}
	code, output, err := node.Exec(lab.ctx, []string{"mc", "mb", "fixture/" + bucket})
	if err != nil {
		t.Fatal("S3 fixture bucket creation could not start")
	}
	if _, err := io.Copy(io.Discard, output); err != nil || code != 0 {
		t.Fatalf("S3 fixture bucket creation failed (exit %d)", code)
	}
	return lab.ctx, "http://" + net.JoinHostPort("127.0.0.1", bindings[0].HostPort), accessKey, secretKey
}

type s3LoopbackWait struct{ *wait.HTTPStrategy }

func (strategy s3LoopbackWait) WaitUntilReady(ctx context.Context, target wait.StrategyTarget) error {
	return strategy.HTTPStrategy.WaitUntilReady(ctx, s3LoopbackTarget{target})
}

type s3LoopbackTarget struct{ wait.StrategyTarget }

// Docker gateway discovery inside a runner cannot reach a loopback-only binding.
func (s3LoopbackTarget) Host(context.Context) (string, error) { return "127.0.0.1", nil }

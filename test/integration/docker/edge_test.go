//go:build integration

package docker_test

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/traefik"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"
)

const edgeImage = "docker.io/library/traefik:v3.8.0@sha256:00c9734983e74ae35a1fc18eaee9e9da13f3dde95c4e45b3b8c3b60e0dbd2d17"

type edgeRoute struct{ intent runtime.RouteIntent }

func (a edgeRoute) Kind() work.ActionKind            { return work.ActionApplyRoute }
func (a edgeRoute) Resource() work.ResourceRef       { return a.intent.Resource }
func (a edgeRoute) RouteIntent() runtime.RouteIntent { return a.intent }

// E2E-05, CH-07. The lab relay represents a private node-to-edge uplink.
func testEdgeBackends(t *testing.T, nodes [3]node, labs []testkit.DinDNode, digest work.Digest) {
	t.Helper()
	ctx := nodes[0].ctx
	host := must(client.New(client.FromEnv))
	t.Cleanup(func() { _ = host.Close() })
	edgeName := labs[0].Name + "-edge"
	uplink := must(host.NetworkCreate(ctx, edgeName, client.NetworkCreateOptions{Driver: "bridge", Internal: true}))
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, err := host.NetworkRemove(cleanup, uplink.ID, client.NetworkRemoveOptions{})
		check(t, err)
	})

	intent := runtime.RouteIntent{
		Resource: work.ResourceRef{ID: work.ID{0x40}, Generation: 1, Fence: 1},
		Hostname: "e2e-docker.edge.test",
	}
	var replicas [2]runtime.ResolvedPlacement
	for i, n := range nodes[:2] {
		lab := labs[i]
		must(host.NetworkConnect(ctx, uplink.ID, client.NetworkConnectOptions{Container: lab.Name}))
		t.Cleanup(func() {
			cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_, err := host.NetworkDisconnect(cleanup, uplink.ID, client.NetworkDisconnectOptions{Container: lab.Name})
			check(t, err)
		})
		item := must(host.ContainerInspect(ctx, lab.Name, client.ContainerInspectOptions{}))
		privateIP := item.Container.NetworkSettings.Networks[edgeName].IPAddress
		input := placement(n, 0x41, fixtureRepo, digest)
		replicas[i] = input
		apply(t, n, input)
		replica := onlyReplica(t, n, input, true)
		intent.Backends = append(intent.Backends, startLabRelay(t, n, lab, input, replica, privateIP.String()))
	}

	if _, err := host.ImageInspect(ctx, edgeImage); err != nil {
		check(t, must(host.ImagePull(ctx, edgeImage, client.ImagePullOptions{})).Wait(ctx))
	}
	root := filepath.Join(t.TempDir(), "routes")
	check(t, os.MkdirAll(filepath.Join(root, "dynamic"), 0o755))
	edge := must(host.ContainerCreate(ctx, client.ContainerCreateOptions{
		Name: edgeName, Image: edgeImage,
		Config: &container.Config{Cmd: []string{
			"--entrypoints.web.address=:8000", "--providers.file.directory=/dynamic", "--providers.file.watch=true",
		}},
		HostConfig: &container.HostConfig{
			NetworkMode: container.NetworkMode(uplink.ID),
			Mounts:      []mount.Mount{{Type: mount.TypeBind, Source: filepath.Join(root, "dynamic"), Target: "/dynamic", ReadOnly: true}},
		},
	}))
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, err := host.ContainerRemove(cleanup, edge.ID, client.ContainerRemoveOptions{Force: true})
		check(t, err)
	})
	must(host.ContainerStart(ctx, edge.ID, client.ContainerStartOptions{}))
	item := must(host.ContainerInspect(ctx, edge.ID, client.ContainerInspectOptions{}))
	address := net.JoinHostPort(item.Container.NetworkSettings.Networks[edgeName].IPAddress.String(), "8000")
	transport := &http.Transport{DisableKeepAlives: true}
	probe := &http.Client{Transport: transport, Timeout: time.Second}
	request := func(ctx context.Context, host runtime.ApprovedHostname) (traefik.ProbeResponse, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+address+"/", nil)
		if err != nil {
			return traefik.ProbeResponse{}, err
		}
		req.Host = string(host)
		response, err := probe.Do(req)
		if err != nil {
			return traefik.ProbeResponse{}, err
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 1024))
		closeErr := response.Body.Close()
		if response.StatusCode == 200 && string(body) != fixtureBody {
			return traefik.ProbeResponse{}, fmt.Errorf("unexpected backend body %q", body)
		}
		if readErr != nil || closeErr != nil {
			return traefik.ProbeResponse{}, fmt.Errorf("incomplete reply: %v %v", readErr, closeErr)
		}
		return traefik.ProbeResponse{StatusCode: response.StatusCode, Revision: response.Header.Get(traefik.RevisionHeader)}, nil
	}
	renderer := must(traefik.New(ctx, root, request, traefik.Options{EntryPoint: "web"}))
	t.Cleanup(func() { check(t, renderer.Close()) })
	prepared := must(renderer.Prepare(ctx, runtime.LastKnownRoute{}, intent))
	must(renderer.Apply(ctx, bind(nodes[0].target, edgeRoute{intent}), prepared))
	path := filepath.Join(root, "dynamic", "route-"+intent.Resource.ID.String()+".yml")
	second := net.JoinHostPort(intent.Backends[1].Host, strconv.Itoa(int(intent.Backends[1].Port)))
	waitEdgeMembership(t, ctx, path, second, true, 15*time.Second)

	must(host.ContainerPause(ctx, labs[1].Name, client.ContainerPauseOptions{}))
	paused := true
	t.Cleanup(func() {
		if paused {
			_, _ = host.ContainerUnpause(context.Background(), labs[1].Name, client.ContainerUnpauseOptions{})
		}
	})
	waitEdgeMembership(t, ctx, path, second, false, 15*time.Second)
	for range 20 {
		response, err := request(ctx, intent.Hostname)
		if err != nil || response.StatusCode != 200 || response.Revision == "" {
			t.Fatalf("노드 정지 뒤 에지 응답: %+v, %v", response, err)
		}
	}
	must(host.ContainerUnpause(ctx, labs[1].Name, client.ContainerUnpauseOptions{}))
	paused = false
	waitEdgeMembership(t, ctx, path, second, true, 30*time.Second)

	failed := replicas[1]
	must(nodes[1].engine.ContainerKill(ctx, name(failed), client.ContainerKillOptions{Signal: "SIGKILL"}))
	waitEdgeMembership(t, ctx, path, second, false, 15*time.Second)
	alive := replicas[0]
	seen := observe(t, nodes[0], alive)
	if len(seen.Docker) != 1 || !seen.Docker[0].Running {
		t.Fatalf("미승인 자동 재배치 또는 생존 노드 손실: %+v", seen)
	}
	apply(t, nodes[1], failed)
	waitEdgeMembership(t, ctx, path, second, true, 30*time.Second)
	t.Run("CT-LC-06 probe through restart", func(t *testing.T) {
		old := replicas[0]
		oldID := containerID(ctx, nodes[0], old)
		stop := make(chan struct{})
		done := make(chan error, 1)
		first := make(chan struct{})
		go func() {
			defer close(done)
			for sent := false; ; sent = true {
				response, err := request(ctx, intent.Hostname)
				if err != nil || response.StatusCode != 200 {
					done <- fmt.Errorf("재시작 탐침 실패: %+v, %v", response, err)
					return
				}
				if !sent {
					close(first)
				}
				select {
				case <-stop:
					return
				case <-time.After(20 * time.Millisecond):
				}
			}
		}()
		t.Cleanup(func() { close(stop); check(t, <-done) })
		select {
		case <-first:
		case err := <-done:
			t.Fatal(err)
		}
		next := old
		next.Resource.Generation++
		next.Resource.Fence++
		next.RestartOrdinal = 1
		apply(t, nodes[0], next)
		newID := containerID(ctx, nodes[0], next)
		if newID == oldID {
			t.Fatal("새 컨테이너가 생성되지 않음")
		}
		candidate := observe(t, nodes[0], next).Docker[0]
		oldRoute := intent.Resource
		intent.Resource.Generation++
		intent.Resource.Fence++
		intent.Backends = []runtime.ApprovedEndpoint{
			startLabRelay(t, nodes[0], labs[0], next, candidate, intent.Backends[0].Host),
		}
		address := net.JoinHostPort(intent.Backends[0].Host, strconv.Itoa(int(intent.Backends[0].Port)))
		update := must(renderer.Prepare(ctx, runtime.LastKnownRoute{Resource: oldRoute, Digest: prepared.Digest}, intent))
		must(renderer.Apply(ctx, bind(nodes[0].target, edgeRoute{intent}), update))
		waitEdgeMembership(t, ctx, path, address, true, 15*time.Second)
		old.Resource = next.Resource
		retire := *old.Docker
		old.Docker = &retire
		old.Docker.Operation = runtime.DockerRetire
		apply(t, nodes[0], old)
		if _, err := nodes[0].engine.ContainerInspect(ctx, oldID, client.ContainerInspectOptions{}); err == nil {
			t.Fatal("은퇴할 컨테이너가 남음")
		}
		next.Resource.Generation++
		next.Resource.Fence++
		apply(t, nodes[0], next)
		if containerID(ctx, nodes[0], next) != newID {
			t.Fatal("같은 순번의 수렴이 컨테이너를 교체함")
		}
	})

}

func waitEdgeMembership(t *testing.T, ctx context.Context, path, endpoint string, included bool, limit time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		data := must(os.ReadFile(path))
		if bytes.Contains(data, []byte(endpoint)) == included {
			// The watched file precedes Traefik's provider reload.
			select {
			case <-time.After(2300 * time.Millisecond):
				return
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		}
		select {
		case <-ctx.Done():
			t.Fatalf("에지 백엔드 %s 포함=%t: %v", endpoint, included, ctx.Err())
		case <-ticker.C:
		}
	}
}

func startLabRelay(t *testing.T, n node, lab testkit.DinDNode, input runtime.ResolvedPlacement, replica runtime.DockerReplica, ip string) runtime.ApprovedEndpoint {
	t.Helper()
	ctx := n.ctx
	port, _ := network.PortFrom(8090, network.TCP)
	privateIP := must(netip.ParseAddr(ip))
	relay := must(n.engine.ContainerCreate(ctx, client.ContainerCreateOptions{
		Name: lab.Name + "-relay-" + strconv.FormatUint(input.RestartOrdinal, 10), Image: lab.ImageID,
		Config: &container.Config{
			User: "10000:10000", Cmd: []string{"nc", "-lk", "-p", "8090", "-e", "/relay"},
			Env:          []string{"RELAY_ADDRESS=" + replica.Address, "RELAY_PORT=" + strconv.Itoa(int(replica.Port))},
			ExposedPorts: network.PortSet{port: {}},
		},
		HostConfig: &container.HostConfig{
			NetworkMode: "bridge", CapDrop: []string{"ALL"}, SecurityOpt: []string{"no-new-privileges=true"},
			PortBindings: network.PortMap{port: []network.PortBinding{{HostIP: privateIP}}},
		},
	}))
	netName := "cn-net-" + input.Docker.EnvironmentID.String() + "-" + input.ApplicationID.String()
	must(n.engine.NetworkConnect(ctx, netName, client.NetworkConnectOptions{Container: relay.ID}))
	const command = "#!/bin/sh\nexec nc -w 2 \"$RELAY_ADDRESS\" \"$RELAY_PORT\"\n"
	var archive bytes.Buffer
	writer := tar.NewWriter(&archive)
	check(t, writer.WriteHeader(&tar.Header{Name: "relay", Mode: 0o555, Size: int64(len(command))}))
	_, err := writer.Write([]byte(command))
	check(t, err)
	check(t, writer.Close())
	must(n.engine.CopyToContainer(ctx, relay.ID, client.CopyToContainerOptions{DestinationPath: "/", Content: &archive}))
	must(n.engine.ContainerStart(ctx, relay.ID, client.ContainerStartOptions{}))
	started := must(n.engine.ContainerInspect(ctx, relay.ID, client.ContainerInspectOptions{}))
	bindings := started.Container.NetworkSettings.Ports[port]
	if len(bindings) != 1 || bindings[0].HostIP != privateIP {
		t.Fatalf("사설 릴레이 포트 바인딩: %v", bindings)
	}
	return runtime.ApprovedEndpoint{Host: ip, Port: must(validate.Port(bindings[0].HostPort))}
}

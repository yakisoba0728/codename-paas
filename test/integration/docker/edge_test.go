//go:build integration

package docker_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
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

	dockerexec "github.com/codename-dev/codename/internal/adapters/docker"
	"github.com/codename-dev/codename/internal/adapters/traefik"
	nodeexec "github.com/codename-dev/codename/internal/agent/executor"
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/internal/workcodec"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/client"
)

const edgeImage = "docker.io/library/traefik:v3.8.0@sha256:00c9734983e74ae35a1fc18eaee9e9da13f3dde95c4e45b3b8c3b60e0dbd2d17"

var installationID = work.ID{1}

// E2E-05 and CH-07 use the runtime's provisioned workload uplinks.
func testEdgeBackends(t *testing.T, nodes [3]node, labs []testkit.DinDNode, digest work.Digest) {
	t.Helper()
	ctx := nodes[0].ctx
	host := must(client.New(client.FromEnv))
	t.Cleanup(func() { _ = host.Close() })
	edgeName := labs[0].Name + "-edge"
	uplink := must(host.NetworkCreate(ctx, edgeName, client.NetworkCreateOptions{Driver: "bridge", Internal: true}))
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_, err := host.NetworkRemove(cleanup, uplink.ID, client.NetworkRemoveOptions{})
		check(t, err)
	})

	intent := runtime.RouteIntent{
		Resource: work.ResourceRef{ID: work.ID{0x40}, Generation: 1, Fence: 1},
		Hostname: "e2e-docker.edge.test",
	}
	for _, lab := range labs[:2] {
		must(host.NetworkConnect(ctx, uplink.ID, client.NetworkConnectOptions{Container: lab.Name}))
		t.Cleanup(func() {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer cancel()
			_, err := host.NetworkDisconnect(cleanup, uplink.ID, client.NetworkDisconnectOptions{Container: lab.Name})
			check(t, err)
		})
	}

	root, edgeIP := startFixtureEdge(t, ctx, host, edgeName, uplink.ID)
	replicas, backends := configureFixtureUplinks(t, ctx, host, &nodes, labs, edgeIP, edgeName, uplink.ID, digest)
	intent.Backends = backends
	request := fixtureRouteProbe(t, net.JoinHostPort(edgeIP.String(), "8000"))
	target := nodes[0].target
	wrongPublicRevision := false
	public := func(ctx context.Context, host runtime.ApprovedHostname) (traefik.ProbeResponse, error) {
		response, err := request(ctx, host)
		if wrongPublicRevision {
			response.Revision = "mismatch"
		}
		return response, err
	}
	renderer := must(traefik.New(ctx, root, request, traefik.Options{EntryPoint: "web", Target: target, Installation: installationID, PublicProbe: public}))
	t.Cleanup(func() { check(t, renderer.Close()) })
	signed := signedEdgeRoute(t, target, intent)
	if receipt := must(renderer.ApplySigned(ctx, signed)); receipt.PublicReadyAt.IsZero() {
		t.Fatal("signed route has no matching revision evidence")
	}
	assertUnapprovedUplinkPeer(t, ctx, host, uplink.ID, edgeName, backends[0])
	wrongPublicRevision = true
	if receipt := must(renderer.ApplySigned(ctx, signed)); !receipt.PublicReadyAt.IsZero() {
		t.Fatal("different public revision marked ready")
	}
	path := filepath.Join(root, "dynamic", "route-"+intent.Resource.ID.String()+".yml")
	second := net.JoinHostPort(intent.Backends[1].Host, strconv.Itoa(int(intent.Backends[1].Port)))
	waitEdgeMembership(t, ctx, path, second, true, 15*time.Second)

	exerciseUplinkOutages(t, ctx, host, nodes, labs, replicas, request, intent.Hostname, path, second)
}

func startFixtureEdge(t *testing.T, ctx context.Context, host *client.Client, edgeName, networkID string) (string, netip.Addr) {
	t.Helper()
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
			NetworkMode: container.NetworkMode(networkID),
			Mounts:      []mount.Mount{{Type: mount.TypeBind, Source: filepath.Join(root, "dynamic"), Target: "/dynamic", ReadOnly: true}},
		},
	}))
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_, err := host.ContainerRemove(cleanup, edge.ID, client.ContainerRemoveOptions{Force: true})
		check(t, err)
	})
	must(host.ContainerStart(ctx, edge.ID, client.ContainerStartOptions{}))
	item := must(host.ContainerInspect(ctx, edge.ID, client.ContainerInspectOptions{}))
	return root, item.Container.NetworkSettings.Networks[edgeName].IPAddress
}

func configureFixtureUplinks(t *testing.T, ctx context.Context, host *client.Client, nodes *[3]node, labs []testkit.DinDNode, edgeIP netip.Addr, edgeName, networkID string, digest work.Digest) ([2]runtime.ResolvedPlacement, []runtime.ApprovedEndpoint) {
	t.Helper()
	netConfig := must(host.NetworkInspect(ctx, networkID, client.NetworkInspectOptions{})).Network.IPAM.Config
	if len(netConfig) == 0 || !netConfig[0].Gateway.IsValid() {
		t.Fatal("fixture bridge did not expose a host gateway")
	}
	peers := []netip.Addr{edgeIP, netConfig[0].Gateway}
	var replicas [2]runtime.ResolvedPlacement
	var backends []runtime.ApprovedEndpoint
	executable := os.Getenv("CN_TEST_UPLINK_AGENT")
	if !filepath.IsAbs(executable) {
		t.Fatal("CN_TEST_UPLINK_AGENT must name the compiled workload agent")
	}
	for i := range nodes[:2] {
		private := must(host.ContainerInspect(ctx, labs[i].Name, client.ContainerInspectOptions{})).Container.NetworkSettings.Networks[edgeName].IPAddress
		nodes[i].executor = must(dockerexec.New(nodes[i].engine, installationID, nodes[i].target, dockerexec.Options{
			Uplink: &dockerexec.UplinkOptions{Address: private, Peers: peers, Image: fixtureRepo + "@sha256:" + digest.String(), Executable: executable},
		}))
		input := placement(nodes[i], 0x41, fixtureRepo, digest)
		replicas[i] = input
		planned := plan(t, nodes[i], input)
		receipt, err := nodes[i].executor.Apply(ctx, bind(nodes[i].target, planned.Actions[0]))
		if err != nil || receipt.Outcome != runtime.OutcomeObserved {
			t.Fatalf("provision workload uplink: receipt=%+v error=%v cause=%v", receipt, err, errors.Unwrap(err))
		}
		replica := onlyReplica(t, nodes[i], input, true)
		if !replica.Uplink.IsValid() || replica.Uplink.Addr() != private {
			t.Fatalf("missing provisioned private uplink: %+v", replica)
		}
		backends = append(backends, runtime.ApprovedEndpoint{Host: private.String(), Port: replica.Uplink.Port()})
	}
	return replicas, backends
}

func fixtureRouteProbe(t *testing.T, address string) traefik.Probe {
	t.Helper()
	transport := &http.Transport{DisableKeepAlives: true}
	probe := &http.Client{Transport: transport, Timeout: time.Second}
	return func(ctx context.Context, host runtime.ApprovedHostname) (traefik.ProbeResponse, error) {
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
			return traefik.ProbeResponse{}, fmt.Errorf("incomplete reply: %w", errors.Join(readErr, closeErr))
		}
		return traefik.ProbeResponse{StatusCode: response.StatusCode, Revision: response.Header.Get(traefik.RevisionHeader)}, nil
	}
}

func exerciseUplinkOutages(t *testing.T, ctx context.Context, host *client.Client, nodes [3]node, labs []testkit.DinDNode, replicas [2]runtime.ResolvedPlacement, request traefik.Probe, hostname runtime.ApprovedHostname, path, second string) {
	t.Helper()
	must(host.ContainerPause(ctx, labs[1].Name, client.ContainerPauseOptions{}))
	paused := true
	t.Cleanup(func() {
		if paused {
			_, _ = host.ContainerUnpause(context.Background(), labs[1].Name, client.ContainerUnpauseOptions{})
		}
	})
	waitEdgeMembership(t, ctx, path, second, false, 15*time.Second)
	for range 20 {
		response, err := request(ctx, hostname)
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
	retireUplinkFixture(t, nodes[1], failed)
}

func retireUplinkFixture(t *testing.T, n node, placement runtime.ResolvedPlacement) {
	t.Helper()
	relayName := name(placement) + "-uplink"
	relay := must(n.engine.ContainerInspect(n.ctx, relayName, client.ContainerInspectOptions{})).Container
	if len(relay.Mounts) != 1 || relay.Mounts[0].Name == "" {
		t.Fatal("workload uplink fixture has no private executable volume")
	}
	placement.Docker.Operation = runtime.DockerRetire
	placement.Resource.Generation++
	placement.Resource.Fence++
	action := must(runtime.NewDockerAction(placement))
	receipt, err := n.executor.Apply(n.ctx, bind(n.target, action))
	check(t, err)
	if receipt.Outcome != runtime.OutcomeObserved || len(observe(t, n, placement).Docker) != 0 {
		t.Fatalf("retired workload and uplink were still observed: %+v", receipt)
	}
	volumes := must(n.engine.VolumeList(n.ctx, client.VolumeListOptions{}))
	for _, volume := range volumes.Items {
		if volume.Name == relay.Mounts[0].Name {
			t.Fatal("retirement left the workload uplink executable volume")
		}
	}
}

func waitEdgeMembership(t *testing.T, ctx context.Context, path, endpoint string, included bool, limit time.Duration) {
	t.Helper()
	root := must(os.OpenRoot(filepath.Dir(path)))
	defer func() { check(t, root.Close()) }()
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		data := must(root.ReadFile(filepath.Base(path)))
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

func assertUnapprovedUplinkPeer(t *testing.T, ctx context.Context, host *client.Client, networkID, prefix string, endpoint runtime.ApprovedEndpoint) {
	t.Helper()
	peer := must(host.ContainerCreate(ctx, client.ContainerCreateOptions{
		Name: prefix + "-unapproved", Image: testkit.OCIImage,
		Config:     &container.Config{Cmd: []string{"sleep", "120"}},
		HostConfig: &container.HostConfig{NetworkMode: container.NetworkMode(networkID)},
	}))
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_, err := host.ContainerRemove(cleanup, peer.ID, client.ContainerRemoveOptions{Force: true})
		check(t, err)
	})
	must(host.ContainerStart(ctx, peer.ID, client.ContainerStartOptions{}))
	body, code, err := wget(ctx, node{engine: host}, peer.ID, runtime.DockerReplica{Address: endpoint.Host, Port: endpoint.Port})
	check(t, err)
	if code == 0 || bytes.Contains([]byte(body), []byte(fixtureBody)) {
		t.Fatalf("unapproved peer reached the workload uplink: exit=%d body=%q", code, body)
	}
	t.Log("allowlisted Traefik reached the workload; another peer on the same private network was denied")
}

func signedEdgeRoute(t *testing.T, target runtime.TargetRef, intent runtime.RouteIntent) runtime.VerifiedEnvelope {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	check(t, err)
	binder := nodeexec.EdgeRouteBinder{
		Target: target, Installation: installationID,
		Verify: func(_ context.Context, keyID string, message, signature []byte) error {
			if keyID != "fixture" || !ed25519.Verify(public, message, signature) {
				return workcodec.ErrWorkDenied
			}
			return nil
		},
	}
	route := &agentv1.ApplyRoute{RouteId: intent.Resource.ID.String(), Host: string(intent.Hostname), Profile: workcodec.EdgeProfile}
	for i, endpoint := range intent.Backends {
		binder.Peers = append(binder.Peers, netip.AddrPortFrom(must(netip.ParseAddr(endpoint.Host)), endpoint.Port))
		route.Backends = append(route.Backends, &agentv1.BackendEndpoint{
			Uid: (work.ID{byte(i + 1)}).String(), PrivateAddress: endpoint.Host, Port: uint32(endpoint.Port),
		})
	}
	wire := &workcodec.SignedEnvelope{
		InstallationId: installationID.String(), OrgId: work.ID{5}.String(),
		AgentId: target.AgentID.String(), TargetId: target.TargetID.String(),
		TargetKind: workcodec.ServerTarget, Role: workcodec.EdgeRole, OperationId: work.ID{6}.String(),
		ResourceId: intent.Resource.ID.String(), ResourceGeneration: uint64(intent.Resource.Generation),
		ResourceFence: uint64(intent.Resource.Fence), SigningFormat: 1, KeyId: "fixture",
		Scope: agentv1.WorkScope_WORK_SCOPE_ORGANIZATION, Action: agentv1.Action_ACTION_APPLY_ROUTE,
		Input: &agentv1.WorkInput{Action: &agentv1.WorkInput_ApplyRoute{ApplyRoute: route}},
	}
	inputDigest := must(workcodec.InputDigest(wire.Input))
	wire.InputDigest = inputDigest[:]
	digest := must(workcodec.WorkDigest(wire))
	wire.WorkDigest = digest[:]
	wire.Signature = ed25519.Sign(private, must(workcodec.SigningInput(wire)))

	denied := binder
	denied.Peers = denied.Peers[:1]
	if _, err := denied.Bind(t.Context(), wire); !errors.Is(err, workcodec.ErrWorkDenied) {
		t.Fatal("approved signature bypassed the peer allowlist")
	}
	invalid := workcodec.Clone(wire)
	invalid.Signature[0] ^= 1
	if _, err := binder.Bind(t.Context(), invalid); !errors.Is(err, workcodec.ErrWorkDenied) {
		t.Fatal("invalid signature passed the edge binder")
	}
	return must(binder.Bind(t.Context(), wire))
}

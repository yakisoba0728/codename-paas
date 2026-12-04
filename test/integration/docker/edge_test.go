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
	"github.com/codename-dev/codename/internal/transport/egress/probe"
	"github.com/codename-dev/codename/internal/workcodec"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/client"
)

const edgeImage = "docker.io/library/traefik:v3.8.0@sha256:00c9734983e74ae35a1fc18eaee9e9da13f3dde95c4e45b3b8c3b60e0dbd2d17"

var installationID = work.ID{1}

type fixtureEdge struct {
	host                *client.Client
	name, network, root string
	ip                  netip.Addr
	request             traefik.Probe
	replicas            [2]runtime.ResolvedPlacement
	backends            []runtime.ApprovedEndpoint
	allowed             []runtime.EdgePeerRange
}

func openFixtureEdge(t *testing.T, nodes *[3]node, labs []testkit.DinDNode, digest work.Digest) fixtureEdge {
	t.Helper()
	ctx := nodes[0].ctx
	host := must(client.New(client.FromEnv))
	t.Cleanup(func() { _ = host.Close() })
	edgeName := labs[0].Name + "-edge"
	uplink := must(host.NetworkCreate(ctx, edgeName, client.NetworkCreateOptions{Driver: "bridge", Internal: true, Labels: edgeAdvisoryLabels(labs[0].Name)}))
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_, err := host.NetworkRemove(cleanup, uplink.ID, client.NetworkRemoveOptions{})
		check(t, err)
	})

	for _, lab := range labs {
		must(host.NetworkConnect(ctx, uplink.ID, client.NetworkConnectOptions{Container: lab.Name}))
		t.Cleanup(func() {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer cancel()
			_, err := host.NetworkDisconnect(cleanup, uplink.ID, client.NetworkDisconnectOptions{Container: lab.Name})
			check(t, err)
		})
	}

	root, edgeIP := startFixtureEdge(t, ctx, host, edgeName, uplink.ID)
	replicas, backends, allowed := configureFixtureUplinks(t, ctx, host, nodes, labs, edgeIP, edgeName, uplink.ID, digest)
	request := fixtureRouteProbe(t, host, edgeName, net.JoinHostPort(edgeIP.String(), "8000"))
	return fixtureEdge{host, edgeName, uplink.ID, root, edgeIP, request, replicas, backends, allowed}
}

// E2E-05 and CH-07 use the runtime's provisioned workload uplinks.
func testEdgeBackends(t *testing.T, nodes [3]node, labs []testkit.DinDNode, digest work.Digest) {
	t.Helper()
	edge := openFixtureEdge(t, &nodes, labs, digest)
	ctx, host, edgeName, root, edgeIP := nodes[0].ctx, edge.host, edge.name, edge.root, edge.ip
	replicas, backends, allowed, request := edge.replicas, edge.backends, edge.allowed, edge.request

	intent := runtime.RouteIntent{
		Resource: work.ResourceRef{ID: work.ID{0x40}, Generation: 1, Fence: 1},
		Hostname: "e2e-docker.edge.test",
	}
	intent.Backends = backends
	target := nodes[0].target
	publicUnavailable := false
	public := func(ctx context.Context, host runtime.ApprovedHostname) (traefik.ProbeResponse, error) {
		response, err := request(ctx, host)
		if publicUnavailable {
			response.StatusCode = http.StatusServiceUnavailable
		}
		return response, err
	}
	renderer := must(traefik.New(ctx, root, request, traefik.Options{EntryPoint: "web", Target: target, Installation: installationID, PublicProbe: public}))
	t.Cleanup(func() { check(t, renderer.Close()) })
	signed := signedEdgeRoute(t, ctx, target, intent, allowed)
	if receipt := must(renderer.ApplySigned(ctx, signed)); receipt.PublicReadyAt.IsZero() {
		t.Fatal("signed route has no matching revision evidence")
	}
	assertUnapprovedUplinkPeer(t, ctx, host, edge.network, edgeName, edgeIP, backends[0])
	publicUnavailable = true
	if receipt := must(renderer.ApplySigned(ctx, signed)); !receipt.PublicReadyAt.IsZero() {
		t.Fatal("failed public reachability marked ready")
	}
	publicUnavailable = false
	intent = testRelayReallocation(t, nodes[0], replicas[0], renderer, intent, allowed)
	path := filepath.Join(root, "dynamic", "route-"+intent.Resource.ID.String()+".yml")
	second := net.JoinHostPort(intent.Backends[1].Host, strconv.Itoa(int(intent.Backends[1].Port)))
	waitEdgeMembership(t, ctx, path, second, true, 15*time.Second)

	exerciseUplinkOutages(t, ctx, host, nodes, labs, replicas, request, intent.Hostname, path, second)
	intent = testControlPlaneRelocation(t, ctx, host, labs[1].Name, nodes, replicas, renderer, intent, path, allowed)
	testRestartThroughUplink(t, nodes[0], replicas[0], renderer, request, intent, path, allowed)
	t.Run("stateful production readiness", func(t *testing.T) {
		testStatefulProductionReadiness(t, nodes[0], digest)
	})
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
		Config: &container.Config{Labels: edgeAdvisoryLabels(edgeName), Cmd: []string{
			"--api.insecure=true", "--entrypoints.traefik.address=127.0.0.1:8080", "--entrypoints.web.address=:8000", "--providers.file.directory=/dynamic", "--providers.file.watch=true",
		}},
		HostConfig: &container.HostConfig{
			NetworkMode: "bridge",
			Mounts:      []mount.Mount{{Type: mount.TypeBind, Source: filepath.Join(root, "dynamic"), Target: "/dynamic", ReadOnly: true}},
		},
	}))
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_, err := host.ContainerRemove(cleanup, edge.ID, client.ContainerRemoveOptions{Force: true})
		check(t, err)
	})
	must(host.NetworkConnect(ctx, networkID, client.NetworkConnectOptions{Container: edge.ID}))
	must(host.ContainerStart(ctx, edge.ID, client.ContainerStartOptions{}))
	item := must(host.ContainerInspect(ctx, edge.ID, client.ContainerInspectOptions{}))
	return root, item.Container.NetworkSettings.Networks[edgeName].IPAddress
}

func configureFixtureUplinks(t *testing.T, ctx context.Context, host *client.Client, nodes *[3]node, labs []testkit.DinDNode, edgeIP netip.Addr, edgeName, networkID string, digest work.Digest) ([2]runtime.ResolvedPlacement, []runtime.ApprovedEndpoint, []runtime.EdgePeerRange) {
	t.Helper()
	netConfig := must(host.NetworkInspect(ctx, networkID, client.NetworkInspectOptions{})).Network.IPAM.Config
	if len(netConfig) == 0 || !netConfig[0].Gateway.IsValid() {
		t.Fatal("fixture bridge did not expose a host gateway")
	}
	peers := []netip.Addr{edgeIP, netConfig[0].Gateway}
	var replicas [2]runtime.ResolvedPlacement
	var backends []runtime.ApprovedEndpoint
	var allowed []runtime.EdgePeerRange
	executable := os.Getenv("CN_TEST_UPLINK_AGENT")
	if !filepath.IsAbs(executable) {
		t.Fatal("CN_TEST_UPLINK_AGENT must name the compiled workload agent")
	}
	for i := range nodes {
		private := must(host.ContainerInspect(ctx, labs[i].Name, client.ContainerInspectOptions{})).Container.NetworkSettings.Networks[edgeName].IPAddress
		allowed = append(allowed, runtime.EdgePeerRange{Address: private, First: 32768, Last: 65535})
		nodes[i].executor = must(dockerexec.New(nodes[i].engine, installationID, nodes[i].target, dockerexec.Options{
			Uplink: &dockerexec.UplinkOptions{Address: private, Peers: peers, Image: fixtureRepo + "@sha256:" + digest.String(), Executable: executable},
		}))
		if i >= len(replicas) {
			continue
		}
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
		waitProductionReady(t, ctx, nodes[i], input)
		backends = append(backends, runtime.ApprovedEndpoint{Host: private.String(), Port: replica.Uplink.Port()})
	}
	return replicas, backends, allowed
}

func waitProductionReady(t *testing.T, ctx context.Context, n node, input runtime.ResolvedPlacement) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	for {
		if state, err := n.executor.Observe(ctx, n.target, input.Resource); err == nil && state.Ready {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("production readiness was not observed for %v", input.Resource)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func fixtureRouteProbe(t *testing.T, engine *client.Client, edge, address string) traefik.Probe {
	t.Helper()
	transport := &http.Transport{DisableKeepAlives: true}
	client := &http.Client{Transport: transport, Timeout: time.Second}
	return func(ctx context.Context, host runtime.ApprovedHostname) (traefik.ProbeResponse, error) {
		status, revision, err := probe.TraefikRoute(func() (string, error) {
			state, err := testkit.DockerExecOutput(ctx, engine, edge, "wget", "-qO-", "http://127.0.0.1:8080/api/http/routers")
			if err != nil {
				return "", err
			}
			return probe.TraefikRevision(bytes.NewReader(state), string(host))
		}, func() (int, error) {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+address+"/", nil)
			if err != nil {
				return 0, err
			}
			req.Host = string(host)
			response, err := client.Do(req)
			if err != nil {
				return 0, err
			}
			body, readErr := io.ReadAll(io.LimitReader(response.Body, 1024))
			closeErr := response.Body.Close()
			if response.StatusCode == 200 && string(body) != fixtureBody {
				return 0, fmt.Errorf("unexpected backend body %q", body)
			}
			if readErr != nil || closeErr != nil {
				return 0, fmt.Errorf("incomplete reply: %w", errors.Join(readErr, closeErr))
			}
			if response.Header.Get("X-Codename-Route-Revision") != "" {
				return 0, errors.New("public route injected a revision header")
			}
			return response.StatusCode, nil
		})
		return traefik.ProbeResponse{StatusCode: status, Revision: revision}, err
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
	unused := observe(t, nodes[2], alive)
	if len(seen.Docker) != 1 || !seen.Docker[0].Running || len(unused.Docker) != 0 {
		t.Fatalf("미승인 자동 재배치 또는 생존 노드 손실: %+v", seen)
	}
	apply(t, nodes[1], failed)
	waitEdgeMembership(t, ctx, path, second, true, 30*time.Second)
}

func testRelayReallocation(t *testing.T, n node, placement runtime.ResolvedPlacement, renderer *traefik.Renderer, intent runtime.RouteIntent, allowed []runtime.EdgePeerRange) runtime.RouteIntent {
	t.Helper()
	t.Run("relay restart with unchanged peer policy", func(t *testing.T) {
		before := onlyReplica(t, n, placement, true)
		relay := must(n.engine.ContainerInspect(n.ctx, name(placement)+"-uplink", client.ContainerInspectOptions{})).Container
		must(n.engine.ContainerStop(n.ctx, relay.ID, client.ContainerStopOptions{Timeout: new(0)}))
		must(n.engine.ContainerStart(n.ctx, relay.ID, client.ContainerStartOptions{}))
		after := onlyReplica(t, n, placement, true)
		if !after.Uplink.IsValid() || before.Uplink == after.Uplink {
			t.Fatalf("fixture did not change the allocated port: %s -> %s", before.Uplink, after.Uplink)
		}
		intent.Resource.Generation++
		intent.Resource.Fence++
		intent.Backends[0] = runtime.ApprovedEndpoint{Host: after.Uplink.Addr().String(), Port: after.Uplink.Port()}
		receipt := must(renderer.ApplySigned(n.ctx, signedEdgeRoute(t, n.ctx, n.target, intent, allowed)))
		if receipt.PublicReadyAt.IsZero() {
			t.Fatal("the restarted relay route failed with the original peer policy")
		}
		t.Logf("같은 피어 정책으로 업링크 포트 %d -> %d 경로 승인", before.Uplink.Port(), after.Uplink.Port())
	})
	return intent
}

func testRestartThroughUplink(t *testing.T, n node, old runtime.ResolvedPlacement, renderer *traefik.Renderer, request traefik.Probe, intent runtime.RouteIntent, path string, allowed []runtime.EdgePeerRange) {
	t.Helper()
	t.Run("CT-LC-06 probe through restart", func(t *testing.T) {
		ctx := requireContinuousProbes(t, n.ctx, request, intent.Hostname)
		oldID := containerID(ctx, n, old)
		next := old
		next.Resource.Generation++
		next.Resource.Fence++
		next.RestartOrdinal = 1
		apply(t, n, next)
		newID := containerID(ctx, n, next)
		if newID == oldID {
			t.Fatal("새 컨테이너가 생성되지 않음")
		}
		candidate := restartUplink(t, n, next)
		updated := intent
		updated.Resource.Generation++
		updated.Resource.Fence++
		updated.Backends = append([]runtime.ApprovedEndpoint(nil), intent.Backends...)
		updated.Backends[0] = runtime.ApprovedEndpoint{Host: candidate.Addr().String(), Port: candidate.Port()}
		must(renderer.ApplySigned(ctx, signedEdgeRoute(t, ctx, n.target, updated, allowed)))
		waitEdgeMembership(t, ctx, path, candidate.String(), true, 15*time.Second)
		old.Resource = next.Resource
		retire := *old.Docker
		old.Docker = &retire
		old.Docker.Operation = runtime.DockerRetire
		apply(t, n, old)
		if _, err := n.engine.ContainerInspect(ctx, oldID, client.ContainerInspectOptions{}); err == nil {
			t.Fatal("은퇴할 컨테이너가 남음")
		}
		next.Resource.Generation++
		next.Resource.Fence++
		apply(t, n, next)
		if containerID(ctx, n, next) != newID {
			t.Fatal("같은 순번의 수렴이 컨테이너를 교체함")
		}
	})
}

func requireContinuousProbes(t *testing.T, ctx context.Context, request traefik.Probe, host runtime.ApprovedHostname) context.Context {
	t.Helper()
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	started := make(chan struct{})
	go func() {
		defer close(done)
		for sent := false; ; sent = true {
			response, err := request(ctx, host)
			if ctx.Err() != nil {
				return
			}
			if err != nil || response.StatusCode != 200 {
				done <- errors.Join(fmt.Errorf("재시작 탐침 실패: %+v", response), err)
				return
			}
			if !sent {
				close(started)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	}()
	t.Cleanup(func() { cancel(); check(t, <-done) })
	select {
	case <-started:
	case err := <-done:
		t.Fatal(err)
	}
	return ctx
}

func restartUplink(t *testing.T, n node, next runtime.ResolvedPlacement) netip.AddrPort {
	t.Helper()
	for _, replica := range observe(t, n, next).Docker {
		if replica.RestartOrdinal == next.RestartOrdinal && replica.Running && replica.Uplink.IsValid() {
			return replica.Uplink
		}
	}
	t.Fatal("재시작한 인스턴스의 uplink가 없습니다.")
	return netip.AddrPort{}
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

func assertUnapprovedUplinkPeer(t *testing.T, ctx context.Context, host *client.Client, networkID, prefix string, edgeIP netip.Addr, endpoint runtime.ApprovedEndpoint) {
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
	if _, err := testkit.DockerExecOutput(ctx, host, peer.ID, "wget", "-T", "2", "-qO-",
		"http://"+net.JoinHostPort(edgeIP.String(), "8080")+"/api/http/routers"); err == nil {
		t.Fatal("data-network peer reached Traefik's local management API")
	}
	t.Log("allowlisted Traefik reached the workload; another peer on the same private network was denied")
}

func signedEdgeRoute(t *testing.T, ctx context.Context, target runtime.TargetRef, intent runtime.RouteIntent, allowed []runtime.EdgePeerRange) runtime.VerifiedEnvelope {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	check(t, err)
	binder := nodeexec.EdgeRouteBinder{
		Target: target, Installation: installationID, PeerRanges: allowed,
		Verify: func(_ context.Context, keyID string, message, signature []byte) error {
			if keyID != "fixture" || !ed25519.Verify(public, message, signature) {
				return workcodec.ErrWorkDenied
			}
			return nil
		},
	}
	route := &agentv1.ApplyRoute{RouteId: intent.Resource.ID.String(), Host: string(intent.Hostname), Profile: workcodec.EdgeProfile}
	for i, endpoint := range intent.Backends {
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
	denied.PeerRanges = denied.PeerRanges[:1]
	if _, err := denied.Bind(ctx, wire); !errors.Is(err, workcodec.ErrWorkDenied) {
		t.Fatal("approved signature bypassed the peer allowlist")
	}
	invalid := workcodec.Clone(wire)
	invalid.Signature[0] ^= 1
	if _, err := binder.Bind(ctx, invalid); !errors.Is(err, workcodec.ErrWorkDenied) {
		t.Fatal("invalid signature passed the edge binder")
	}
	return must(binder.Bind(ctx, wire))
}

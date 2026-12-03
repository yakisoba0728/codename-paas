//go:build integration

package docker_test

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/agent/bootstrap"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	planner "github.com/codename-dev/codename/internal/runtimeplan/docker"
	"github.com/codename-dev/codename/internal/testkit"
	runtimeconformance "github.com/codename-dev/codename/test/integration/runtime"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
)

const fixtureBody = "cn-r3a-ready\n"

type node struct {
	ctx      context.Context
	engine   *client.Client
	executor runtime.RuntimeExecutor
	planner  runtime.RuntimePlanner
	target   work.TargetRef
}

func TestDinD(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	ctx, labs := testkit.DinDWithOptions(t, testkit.DinDOptions{Prefix: testkit.DinDRunPrefix(t, "runtime"), UnixSocket: true})
	var nodes [3]node
	for i, lab := range labs {
		nodes[i] = newNode(t, ctx, lab, byte(i))
	}
	digest := loadFixture(t, ctx, nodes, labs[0].ImageID)
	image := fixtureRepo + "@sha256:" + digest.String()
	repo := fixtureRepo
	t.Run("IR3-D-01", func(t *testing.T) {
		checkConformance(t, nodes[0], placement(nodes[0], 50, repo, digest))
	})
	t.Run("ScaleAndRetireStandalone", func(t *testing.T) {
		testScaleAndRetire(t, nodes[0], nodes[1], digest)
	})
	t.Run("CT-LC-02 same revision new release", func(t *testing.T) {
		testSameRevisionNewRelease(t, nodes[0], digest)
	})
	t.Run("same OCI digest and isolated networks", func(t *testing.T) {
		testPlacement(t, nodes, image, repo, digest)
	})
	t.Run("single writer and retained data", func(t *testing.T) {
		testPinnedVolume(t, nodes, repo, digest)
	})
	t.Run("E2E-05 CH-07 edge to two Docker nodes", func(t *testing.T) {
		testEdgeBackends(t, nodes, labs, digest)
	})
	t.Run("CT-LC-06 stateful restart recovery", func(t *testing.T) {
		testStatefulRestart(t, nodes[0], digest)
	})
	t.Run("foreign collisions", func(t *testing.T) {
		testForeign(t, nodes[2], image, repo, digest)
	})
}

func newNode(t *testing.T, ctx context.Context, lab testkit.DinDNode, index byte) node {
	t.Helper()
	engine := must(lab.NewClient())
	t.Cleanup(func() { check(t, engine.Close()) })
	target := work.TargetRef{Kind: work.RuntimeDocker, TargetID: work.ID{10, index}, AgentID: work.ID{11, index}}
	components, err := bootstrap.OpenRuntime(ctx, bootstrap.RuntimeConfig{
		Role: work.RoleWorkload, Target: target, Installation: work.ID{1},
		DockerSocket: strings.TrimPrefix(engine.DaemonHost(), "unix://"), Kubernetes: &bootstrap.KubernetesRuntimeConfig{},
		DockerReadiness: fixtureWorkloadReadiness(engine),
	})
	check(t, err)
	t.Cleanup(func() { check(t, components.Close()) })
	caps := must(components.Executor.Capabilities(ctx, target))
	if caps.Version != "29.10.1" || caps.APIVersion != "1.57" || len(caps.Diagnostics) != 0 {
		t.Fatalf("Docker 능력 협상 실패: %+v", caps)
	}
	t.Logf("node=%s engine=%s api=%s", lab.Name, caps.Version, caps.APIVersion)
	return node{ctx: ctx, engine: engine, executor: components.Executor, planner: components.Planner, target: target}
}

func fixtureWorkloadReadiness(engine *client.Client) func(context.Context, runtime.DockerReplica) (runtime.PublicProbe, error) {
	return func(ctx context.Context, replica runtime.DockerReplica) (runtime.PublicProbe, error) {
		input := runtime.ResolvedPlacement{Resource: replica.Resource, RevisionID: replica.RevisionID, RestartOrdinal: replica.RestartOrdinal}
		body, exit, err := wget(ctx, node{engine: engine}, name(input), replica)
		result := runtime.PublicProbe{Revision: replica.RevisionID, TLSValid: true}
		if err == nil && exit == 0 && body == fixtureBody {
			result.Reachable, result.StatusCode = true, 200
		}
		return result, err
	}
}

func checkConformance(t *testing.T, n node, in runtime.ResolvedPlacement) {
	t.Helper()
	runtimeconformance.Run(t, runtimeconformance.Fixture{
		Planner: n.planner, Executor: n.executor, Placement: in,
		WorkKey: work.WorkKey{
			InstallationID: in.Docker.InstallationID, OrganizationID: in.Docker.OrganizationID,
			OperationID: work.ID{9}, TargetID: in.Target.TargetID,
		},
		WantCapabilities: runtime.CapabilitySet{
			Runtime: work.RuntimeDocker, Version: "29.10.1", APIVersion: "1.57", Restart: true,
		},
		WantActions:  []work.ActionKind{work.ActionEnsureRevision},
		RequireReady: true,
		Timeout:      15 * time.Second,
	})
}

func placement(n node, resource byte, repo string, digest work.Digest) runtime.ResolvedPlacement {
	return runtime.ResolvedPlacement{
		Target: n.target, Resource: work.ResourceRef{ID: work.ID{resource}, Generation: 1, Fence: 1},
		ApplicationID: work.ID{4}, RevisionID: work.ID{5}, ImageDigest: digest,
		Docker: &runtime.DockerPlacement{
			InstallationID: work.ID{1}, OrganizationID: work.ID{2}, EnvironmentID: work.ID{3},
			Operation: runtime.DockerEnsure, Repository: repo, Port: 8080, Replicas: 1,
		},
	}
}

func plan(t *testing.T, n node, in runtime.ResolvedPlacement) runtime.RuntimePlan {
	t.Helper()
	return must((planner.Planner{}).Plan(in, observe(t, n, in)))
}

func bind(target work.TargetRef, action work.TypedAction) runtime.VerifiedEnvelope {
	return must(runtime.BindVerifiedEnvelope(work.WorkKey{
		InstallationID: work.ID{1}, OrganizationID: work.ID{2},
		OperationID: work.ID{9}, Step: 1, TargetID: target.TargetID,
	}, target, action, work.Digest{9}))
}

func apply(t *testing.T, n node, in runtime.ResolvedPlacement) {
	t.Helper()
	p := plan(t, n, in)
	report := must(n.executor.Apply(n.ctx, bind(n.target, p.Actions[0])))
	if report.Outcome != runtime.OutcomeObserved || report.Resource != in.Resource {
		t.Fatalf("적용 영수증 불일치: %+v", report)
	}
}

func observe(t *testing.T, n node, in runtime.ResolvedPlacement) runtime.Observation {
	t.Helper()
	return must(n.executor.Observe(n.ctx, n.target, in.Resource))
}

func onlyReplica(t *testing.T, n node, in runtime.ResolvedPlacement, running bool) runtime.DockerReplica {
	t.Helper()
	observation := observe(t, n, in)
	if len(observation.Docker) != 1 || observation.Docker[0].Running != running ||
		observation.Docker[0].ImageDigest != in.ImageDigest {
		t.Fatalf("복제본 관측 불일치: %+v", observation)
	}
	return observation.Docker[0]
}

func containerID(ctx context.Context, n node, in runtime.ResolvedPlacement) string {
	result := must(n.engine.ContainerInspect(ctx, name(in), client.ContainerInspectOptions{}))
	return result.Container.ID
}

func name(in runtime.ResolvedPlacement) string {
	name := "cn-app-" + in.Resource.ID.String() + "-" + in.RevisionID.String()
	if in.RestartOrdinal > 0 {
		name += "-" + strconv.FormatUint(in.RestartOrdinal, 10)
	}
	return name
}

func testPlacement(t *testing.T, nodes [3]node, image, repo string, digest work.Digest) {
	t.Helper()
	for i, n := range nodes {
		in := placement(n, 20, repo, digest)
		apply(t, n, in)
		item := onlyReplica(t, n, in, true)
		assertHTTP(t, n, containerID(n.ctx, n, in), item, fixtureBody)
		t.Logf("node=%d digest=sha256:%s HTTP 응답 확인", i, digest)
	}
	testStatelessReplacement(t, nodes[1], placement(nodes[1], 20, repo, digest))
	n := nodes[2]
	in := placement(n, 21, repo, digest)
	in.Docker.EnvironmentID = work.ID{33}
	apply(t, n, in)
	foreign := must(n.engine.ContainerCreate(n.ctx, client.ContainerCreateOptions{
		Name: "cn-r3a-foreign", Image: image, HostConfig: &container.HostConfig{NetworkMode: "none"},
	}))
	must(n.engine.ContainerStart(n.ctx, foreign.ID, client.ContainerStartOptions{}))
	other := onlyReplica(t, n, placement(n, 20, repo, digest), true)
	assertUnreachable(t, n, containerID(n.ctx, n, in), other)
	testRetireIsolation(t, n, in, foreign.ID)
}

func testStatelessReplacement(t *testing.T, n node, prior runtime.ResolvedPlacement) {
	t.Helper()
	next := prior
	next.RevisionID = work.ID{7}
	next.Resource.Generation++
	next.Resource.Fence++
	apply(t, n, next)
	candidates := observe(t, n, next).Docker
	if len(candidates) != 2 || candidates[0].RevisionID != next.RevisionID || candidates[1].RevisionID != prior.RevisionID {
		t.Fatalf("신규·기존 리비전 관측 불일치: %+v", candidates)
	}
	priorID := containerID(n.ctx, n, prior)
	for _, item := range candidates {
		if !item.Running {
			t.Fatalf("트래픽 전환 전에 중단된 후보: %+v", item)
		}
		assertHTTP(t, n, priorID, item, fixtureBody)
	}
	prior.Resource = next.Resource
	prior.Docker.Operation = runtime.DockerRetire
	apply(t, n, prior)
	item := onlyReplica(t, n, next, true)
	assertHTTP(t, n, containerID(n.ctx, n, next), item, fixtureBody)
}

func testRetireIsolation(t *testing.T, n node, in runtime.ResolvedPlacement, foreignID string) {
	t.Helper()
	ctx := n.ctx
	before := must(n.engine.ContainerInspect(ctx, foreignID, client.ContainerInspectOptions{}))
	in.Docker.Operation = runtime.DockerRetire
	apply(t, n, in)
	if len(observe(t, n, in).Docker) != 0 {
		t.Fatal("제거한 복제본이 남음")
	}
	after := must(n.engine.ContainerInspect(ctx, foreignID, client.ContainerInspectOptions{}))
	if before.Container.State.StartedAt != after.Container.State.StartedAt ||
		after.Container.State.Status != container.StateRunning || before.Container.ID != after.Container.ID {
		t.Fatal("소유 외 컨테이너 상태 변경")
	}
}

func testPinnedVolume(t *testing.T, nodes [3]node, repo string, digest work.Digest) {
	t.Helper()
	primary := nodes[0]
	in := placement(primary, 30, repo, digest)
	in.Docker.Volumes = []runtime.DockerVolume{{ClaimID: work.ID{31}, PinnedTargetID: primary.target.TargetID, MountPath: "/data"}}
	apply(t, primary, in)
	updateVolume(t, primary, containerID(primary.ctx, primary, in))
	const body = "redeploy-keeps-this\n"
	assertHTTP(t, primary, containerID(primary.ctx, primary, in), onlyReplica(t, primary, in, true), body)
	action := must(runtime.NewDockerAction(in))

	for _, secondary := range nodes[1:] {
		wrong := in
		wrong.Target = secondary.target
		if _, err := (planner.Planner{}).Plan(wrong, runtime.Observation{}); err == nil {
			t.Fatal("고정 대상 밖에 두 번째 writer를 계획함")
		}
		rejected(t, secondary, action, "E-AGENT-003")
		volumes := must(secondary.engine.VolumeList(primary.ctx, client.VolumeListOptions{}))
		if len(observe(t, secondary, wrong).Docker) != 0 || len(volumes.Items) != 0 {
			t.Fatal("고정 대상 밖에 컨테이너 또는 볼륨이 생성됨")
		}
	}

	old := in.RevisionID
	in.RevisionID, in.Resource.Generation, in.Resource.Fence = work.ID{6}, 2, 2
	apply(t, primary, in)
	assertOnlyWriter(t, primary, in, body)
	rejected(t, primary, action, "E-AGENT-003")

	newRevision := in.RevisionID
	in.RevisionID, in.Resource.Generation, in.Resource.Fence = old, 3, 3
	apply(t, primary, in)
	assertOnlyWriter(t, primary, in, body)
	in.Docker.Operation = runtime.DockerRetire
	apply(t, primary, in)
	in.RevisionID = newRevision
	apply(t, primary, in)
	volumes := must(primary.engine.VolumeList(primary.ctx, client.VolumeListOptions{}))
	if len(volumes.Items) != 1 {
		t.Fatal("은퇴 뒤 관리 볼륨 보존 실패")
	}
}

func assertOnlyWriter(t *testing.T, n node, in runtime.ResolvedPlacement, body string) {
	t.Helper()
	items := observe(t, n, in).Docker
	writers := slices.DeleteFunc(items, func(item runtime.DockerReplica) bool { return !item.Running })
	if len(writers) != 1 || writers[0].RevisionID != in.RevisionID {
		t.Fatalf("writer 상태 불일치: %+v", items)
	}
	list := must(n.engine.ContainerList(n.ctx, client.ContainerListOptions{
		Filters: client.Filters{}.Add("volume", "cn-vol-"+in.Docker.Volumes[0].ClaimID.String()),
	}))
	if len(list.Items) != 1 || list.Items[0].ID != containerID(n.ctx, n, in) {
		t.Fatalf("볼륨에 연결된 실행 중 컨테이너 수: %d", len(list.Items))
	}
	assertHTTP(t, n, list.Items[0].ID, writers[0], body)
}

func testForeign(t *testing.T, n node, image, repo string, digest work.Digest) {
	t.Helper()
	ctx := n.ctx
	in := placement(n, 40, repo, digest)
	foreign := must(n.engine.ContainerCreate(ctx, client.ContainerCreateOptions{
		Name: name(in), Image: image, HostConfig: &container.HostConfig{NetworkMode: "none"},
	}))
	must(n.engine.ContainerStart(ctx, foreign.ID, client.ContainerStartOptions{}))
	for _, op := range []runtime.DockerOperation{runtime.DockerEnsure, runtime.DockerRetire} {
		in.Docker.Operation = op
		rejected(t, n, must(runtime.NewDockerAction(in)), "E-RES-002")
	}
	stillRunning := must(n.engine.ContainerInspect(ctx, foreign.ID, client.ContainerInspectOptions{}))
	if stillRunning.Container.State.Status != container.StateRunning || len(observe(t, n, in).Docker) != 0 {
		t.Fatal("동일 이름의 비소유 컨테이너가 변경되거나 관리 대상으로 관측됨")
	}
}

func rejected(t *testing.T, n node, action work.TypedAction, code string) {
	t.Helper()
	receipt, err := n.executor.Apply(n.ctx, bind(n.target, action))
	if err == nil || receipt.Outcome != runtime.OutcomeRejected || receipt.Code != code {
		t.Fatalf("거부 결과 불일치: %+v (%v), 기대 %s", receipt, err, code)
	}
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

//go:build integration

package rollout_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	adapter "github.com/codename-dev/codename/internal/adapters/docker"
	"github.com/codename-dev/codename/internal/domain/releases"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	planner "github.com/codename-dev/codename/internal/runtimeplan/docker"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/client"
)

var installationID = work.ID{1}
var orgID = work.ID{2}
var placementID = work.ID{5}

type node struct {
	lab         testkit.DinDNode
	engine      *client.Client
	executor    runtime.RuntimeExecutor
	relay       *http.Client
	ensureRelay func(context.Context, endpoint)
	target      releases.Target
}

type endpoint struct {
	node    node
	replica runtime.DockerReplica
}

type edge struct {
	t        *testing.T
	mu       sync.RWMutex
	backends [2]endpoint
	sequence atomic.Uint64
}

func (e *edge) shift(index int, candidate endpoint) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.backends[index] = candidate
}

func (e *edge) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	started := time.Now()
	e.mu.RLock()
	backend := e.backends[e.sequence.Add(1)%uint64(len(e.backends))]
	e.mu.RUnlock()
	trace := dindBackendTrace{ID: request.Header.Get("X-Fixture-Request"), Node: backend.labName(), Revision: backend.replica.RevisionID.String()}
	defer func() {
		trace.TotalUS = time.Since(started).Microseconds()
		raw, err := json.Marshal(trace)
		if err == nil {
			e.t.Logf("DIND_EDGE_REQUEST %s", raw)
		}
	}()
	body, err := backend.fetch(request.Context(), "/", &trace)
	if err != nil {
		trace.Failed = true
	}
	if err != nil {
		http.Error(writer, "backend unavailable", http.StatusBadGateway)
		return
	}
	if body != revisionBody(backend.replica.RevisionID) {
		http.Error(writer, "unexpected backend revision", http.StatusBadGateway)
		return
	}
	_, _ = io.WriteString(writer, body)
}

func newRolloutNodes(t *testing.T) (context.Context, []node) {
	t.Helper()
	t.Setenv("STATE_DIRECTORY", t.TempDir())
	options := testkit.DinDOptions{Prefix: "cn-r4b-", UnixSocket: true}
	if os.Getenv("CODENAME_DIND_COMPARE_EXEC") != "1" {
		options.RelayBinary = filepath.Join(t.TempDir(), "relay.test")
		root, err := filepath.Abs("../../..")
		check(t, err)
		diagnostics, err := testkit.RunGoTool(t.Context(), root, []string{"CGO_ENABLED=0"}, "test",
			"-tags=integration", "-c", "-o", options.RelayBinary, "./test/fixtures/dindrelay")
		if err != nil {
			t.Fatalf("DinD relay build: %v: %s", err, diagnostics)
		}
	}
	ctx, labs := testkit.DinDWithOptions(t, options)
	nodes := make([]node, 2)
	for i := range nodes {
		nodes[i] = setupNode(t, labs[i], uint8(i))
	}
	return ctx, nodes
}

func TestDinDRollout(t *testing.T) {
	ctx, nodes := newRolloutNodes(t)
	stable, update, failing := image(t, ctx, nodes, 1), image(t, ctx, nodes, 2), image(t, ctx, nodes, 3)
	if stable.Digest == update.Digest || update.Digest == failing.Digest || stable.Digest == failing.Digest {
		t.Fatal("세 OCI 아티팩트의 digest가 서로 달라야 함")
	}
	var state releases.State
	proxy := edge{t: t}
	drive(t, ctx, &state, &proxy, nodes, releasePlan(nodes, 1, stable))
	assertServing(t, ctx, &proxy, stable)
	server := httptest.NewServer(&proxy)
	defer server.Close()
	stopLoad, stats := beginLoad(ctx, server.Client(), server.URL)
	defer func() {
		stopLoad()
		for _, sample := range stats.samples {
			raw, err := json.Marshal(sample)
			check(t, err)
			t.Logf("DIND_REQUEST %s", raw)
		}
		if t.Failed() {
			probe, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer cancel()
			for _, n := range nodes {
				logs, err := n.lab.Diagnostics(probe)
				t.Logf("DIND_DAEMON node=%s error=%v tail=%q", n.lab.Name, err, logs)
			}
		}
	}()
	t.Log("PERF_QR_STARTED QR-04")
	for i := range 10 {
		desired := update
		if i%2 == 1 {
			desired = stable
		}
		drive(t, ctx, &state, &proxy, nodes, releasePlan(nodes, byte(i+2), desired))
		if state.Run.Status != releases.Successful {
			t.Fatalf("정상 롤아웃 %d 상태: %+v", i+1, state.Run)
		}
	}
	drive(t, ctx, &state, &proxy, nodes, releasePlan(nodes, 12, failing))
	if state.Run.Status != releases.PartiallyApplied || !state.Mixed() {
		t.Fatalf("부분 실패 상태: %+v", state.Run)
	}
	assertServing(t, ctx, &proxy, failing, stable)
	prior, ok := state.Placements[placementID].DefaultRollback()
	if !ok || prior != stable || !state.ProtectsDigest(stable.Digest) {
		t.Fatalf("롤백 리비전 불일치: %+v", prior)
	}
	t.Log("PERF_QR_STARTED QR-05")
	rollback := releasePlan(nodes, 13, prior)
	rollback.Rollback = true
	started := time.Now()
	drive(t, ctx, &state, &proxy, nodes, rollback)
	assertServing(t, ctx, &proxy, stable)
	elapsed := time.Since(started)
	checkSameRevision(t, ctx, &state, &proxy, nodes, stable)
	stopLoad()
	if elapsed > time.Minute {
		t.Log("PERF_QR_FAILURE QR-05 rollback_deadline")
		t.Fatalf("이전 digest 안정 응답까지의 시간이 60초를 초과함: %s", elapsed)
	}
	if state.Run.Status != releases.Successful || state.Mixed() || stats.requests.Load() < 20 || stats.failed.Load() != 0 {
		t.Log("PERF_QR_FAILURE QR-04 rollout_response_assertion")
		t.Fatalf("롤백/응답 실패: 상태=%v 요청=%d 오류=%d", state.Run.Status, stats.requests.Load(), stats.failed.Load())
	}
	observed := float64(len(stats.samples)-1) / stats.lastStart.Sub(stats.firstStart).Seconds()
	if observed < 19.8 {
		t.Log("PERF_QR_FAILURE QR-04 load_rate_assertion")
		t.Fatalf("요청 부하 부족: %.2f RPS", observed)
	}
	t.Logf("PERF_DIND 정상 교체 10회, %.2f RPS 프로브 %d건 오류 0, 런타임 롤백 구성요소 %s", observed, stats.requests.Load(), elapsed)

}

func TestCTLC06RestartRollout(t *testing.T) {
	ctx, nodes := newRolloutNodes(t)
	revision := image(t, ctx, nodes, 1)
	state, proxy := &releases.State{}, &edge{}
	drive(t, ctx, state, proxy, nodes, releasePlan(nodes, 1, revision))
	failed := releasePlan(nodes, 15, revision)
	failed.Restart = true
	failed.Deployments[0].RestartOrdinal = 41
	check(t, state.Start(failed))
	command, available, err := state.Next(failed.OperationID)
	check(t, err)
	if !available || command.Ordinal != 41 {
		t.Fatalf("failed restart did not claim the issued ordinal: %+v", command)
	}
	check(t, state.Record(releases.Result{Token: command.Token, Effect: releases.Failed, ObservedAt: time.Now()}))
	assertServing(t, ctx, proxy, revision)
	restart := releasePlan(nodes, 16, revision)
	restart.Restart = true
	restart.Deployments[0].RestartOrdinal = 43
	drive(t, ctx, state, proxy, nodes, restart)
	assertServing(t, ctx, proxy, revision)
	for _, n := range nodes {
		target := state.Placements[placementID].Targets[n.target.Ref.TargetID]
		if target.Serving != revision || target.AppliedOrdinal != 43 {
			t.Fatalf("restart changed the revision or reused the failed ordinal: %+v", target)
		}
	}
}

func setupNode(t *testing.T, lab testkit.DinDNode, index byte) node {
	t.Helper()
	engine := must(lab.NewClient())
	t.Cleanup(func() { check(t, engine.Close()) })
	ref := work.TargetRef{Kind: work.RuntimeDocker, TargetID: work.ID{10, index}, AgentID: work.ID{11, index}}
	target := releases.Target{Ref: ref, HostID: work.ID{12, index}, ResourceID: work.ID{13, index}}
	n := node{lab: lab, engine: engine, target: target}
	if socket := lab.RelaySocket; socket != "" {
		relay := must(client.New(client.WithHost("unix://" + socket)))
		t.Cleanup(func() { check(t, relay.Close()) })
		dial := relay.Dialer()
		proxy := &url.URL{Scheme: "http", Host: "relay.invalid"}
		transport := &http.Transport{Proxy: http.ProxyURL(proxy), MaxIdleConnsPerHost: 24,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return dial(ctx) }}
		t.Cleanup(transport.CloseIdleConnections)
		n.relay = &http.Client{Transport: transport}
		var once sync.Once
		n.ensureRelay = func(ctx context.Context, backend endpoint) {
			once.Do(func() {
				container := must(engine.ContainerInspect(ctx, backend.containerName(), client.ContainerInspectOptions{})).Container
				if len(container.NetworkSettings.Networks) != 1 {
					t.Fatal("DinD workload requires exactly one observed network")
				}
				for name := range container.NetworkSettings.Networks {
					check(t, lab.StartHTTPRelay(ctx, engine, name))
				}
				awaitRelay(t, ctx, n.relay)
			})
		}
	}
	n.executor = must(adapter.New(engine, installationID, ref, adapter.Options{
		Readiness: func(ctx context.Context, replica runtime.DockerReplica) (runtime.PublicProbe, error) {
			backend := endpoint{node: n, replica: replica}
			if n.ensureRelay != nil {
				n.ensureRelay(ctx, backend)
			}
			got, err := backend.get(ctx, "/")
			result := runtime.PublicProbe{Revision: replica.RevisionID, TLSValid: true}
			if err == nil && got == revisionBody(replica.RevisionID) {
				result.Reachable, result.StatusCode = true, http.StatusOK
			}
			return result, err
		},
	}))
	return n
}

func checkSameRevision(t *testing.T, ctx context.Context, state *releases.State, proxy *edge, nodes []node, revision releases.Revision) {
	t.Helper()
	inspect := func(n node) (string, map[string]string) {
		name := "cn-app-" + n.target.ResourceID.String() + "-" + revision.ID.String()
		container := must(n.engine.ContainerInspect(ctx, name, client.ContainerInspectOptions{})).Container
		return container.ID, container.Config.Labels
	}
	ids := make([]string, len(nodes))
	labels := make([]map[string]string, len(nodes))
	for i, n := range nodes {
		ids[i], labels[i] = inspect(n)
	}
	same := releasePlan(nodes, 14, revision)
	drive(t, ctx, state, proxy, nodes, same)
	for i, n := range nodes {
		id, current := inspect(n)
		if id != ids[i] || !maps.Equal(current, labels[i]) {
			t.Fatal("같은 리비전 재적용에서 컨테이너 또는 생성 라벨이 바뀜")
		}
	}
	if state.Run.Plan.Generation != 14 || state.Run.Plan.Fence != 14 || state.Run.Status != releases.Successful {
		t.Fatal("같은 리비전 재적용의 세대·펜스가 기록되지 않음")
	}
	t.Log("같은 리비전 재적용: 컨테이너·라벨 유지와 새 세대·펜스 영수증 확인")
}

func releasePlan(nodes []node, number byte, desired releases.Revision) releases.Plan {
	return releases.Plan{
		OperationID: work.ID{number}, Generation: work.Generation(number), Fence: work.ResourceFence(number),
		Deployments: []releases.Deployment{{PlacementID: placementID, Revision: desired,
			Targets: []releases.Target{nodes[0].target, nodes[1].target}}},
	}
}

func drive(t *testing.T, ctx context.Context, state *releases.State, proxy *edge, nodes []node, plan releases.Plan) {
	t.Helper()
	check(t, state.Start(plan))
	for {
		command, available, err := state.Next(plan.OperationID)
		check(t, err)
		if !available {
			return
		}
		index := int(command.Token.Target.TargetID[1])
		effect := runPhase(t, ctx, proxy, nodes[index], index, command)
		check(t, state.Record(releases.Result{Token: command.Token, Effect: effect, ObservedAt: time.Now()}))
	}
}

func runPhase(t *testing.T, ctx context.Context, proxy *edge, n node, index int, cmd releases.Command) releases.Effect {
	t.Helper()
	start := time.Now()
	defer func() {
		t.Logf("DIND_PHASE phase=%v generation=%d target=%s start=%s elapsed_us=%d",
			cmd.Token.Phase, cmd.Token.Resource.Generation, cmd.Token.Target.TargetID,
			start.UTC().Format(time.RFC3339Nano), time.Since(start).Microseconds())
	}()
	switch cmd.Token.Phase {
	case releases.Prepare:
		apply(t, ctx, n, cmd, cmd.Desired, runtime.DockerEnsure)
	case releases.Verify:
		candidate := find(t, ctx, n, cmd)
		if n.ensureRelay != nil {
			n.ensureRelay(ctx, candidate)
		}
		awaitHTTP(t, ctx, candidate, cmd.Desired)
		if index == 1 && cmd.Desired.ID == (work.ID{3}) {
			if _, err := candidate.get(ctx, "/missing-health-check"); err == nil || !strings.Contains(err.Error(), "404") {
				t.Fatalf("명시적 HTTP readiness 실패가 관측되지 않음: %v", err)
			}
			return releases.Failed
		}
	case releases.Shift:
		proxy.shift(index, find(t, ctx, n, cmd))
	case releases.Drain:
		if cmd.Discard {
			discardCandidate(t, ctx, n, cmd)
			break
		}
		retireOtherRevisions(t, ctx, n, cmd)
		t.Logf("PERF_DIND_DRAIN generation=%d target=%s observed_at=%s",
			cmd.Token.Resource.Generation, cmd.Token.Target.TargetID, time.Now().UTC().Format(time.RFC3339Nano))
	}
	return releases.Succeeded
}

func apply(t *testing.T, ctx context.Context, n node, cmd releases.Command, revision releases.Revision, operation runtime.DockerOperation) {
	t.Helper()
	in := runtime.ResolvedPlacement{
		Target: cmd.Token.Target, Resource: cmd.Token.Resource, ApplicationID: work.ID{4},
		RevisionID: revision.ID, ImageDigest: revision.Digest, RestartOrdinal: cmd.Ordinal,
		Docker: &runtime.DockerPlacement{
			InstallationID: installationID, OrganizationID: orgID, EnvironmentID: work.ID{3},
			Operation: operation, Repository: repository, Port: 8080, Replicas: 1,
		},
	}
	observed := must(n.executor.Observe(ctx, in.Target, in.Resource))
	actions := must((planner.Planner{}).Plan(in, observed)).Actions
	envelope := must(runtime.BindVerifiedEnvelope(work.WorkKey{
		InstallationID: installationID, OrganizationID: orgID, OperationID: cmd.Token.OperationID,
		Step: cmd.Token.Sequence, TargetID: cmd.Token.Target.TargetID,
	}, in.Target, actions[0], revision.Digest))
	receipt := must(n.executor.Apply(ctx, envelope))
	if receipt.Outcome != runtime.OutcomeObserved || receipt.Resource != in.Resource {
		t.Fatalf("Docker 적용 결과: %+v", receipt)
	}
}

func retireOtherRevisions(t *testing.T, ctx context.Context, n node, cmd releases.Command) {
	t.Helper()
	observed := must(n.executor.Observe(ctx, n.target.Ref, cmd.Token.Resource))
	for _, item := range observed.Docker {
		if item.RevisionID != cmd.Desired.ID || item.RestartOrdinal != cmd.Ordinal {
			retiring := cmd
			retiring.Ordinal = item.RestartOrdinal
			apply(t, ctx, n, retiring, releases.Revision{ID: item.RevisionID, Digest: item.ImageDigest}, runtime.DockerRetire)
		}
	}
	observed = must(n.executor.Observe(ctx, n.target.Ref, cmd.Token.Resource))
	if len(observed.Docker) != 1 || observed.Docker[0].RevisionID != cmd.Desired.ID ||
		observed.Docker[0].RestartOrdinal != cmd.Ordinal || !observed.Docker[0].Running {
		t.Fatalf("drain 이후 실제 복제본: %+v", observed.Docker)
	}
}

// discardCandidate retires only the failed candidate the command names. The
// revision that served before the run keeps serving.
func discardCandidate(t *testing.T, ctx context.Context, n node, cmd releases.Command) {
	t.Helper()
	observed := must(n.executor.Observe(ctx, n.target.Ref, cmd.Token.Resource))
	for _, item := range observed.Docker {
		if item.RevisionID == cmd.Retiring.ID && item.RestartOrdinal == cmd.Ordinal {
			apply(t, ctx, n, cmd, releases.Revision{ID: item.RevisionID, Digest: item.ImageDigest}, runtime.DockerRetire)
		}
	}
	observed = must(n.executor.Observe(ctx, n.target.Ref, cmd.Token.Resource))
	if len(observed.Docker) != 1 || observed.Docker[0].RevisionID != cmd.Previous.ID ||
		observed.Docker[0].RestartOrdinal != cmd.PreviousOrdinal || !observed.Docker[0].Running {
		t.Fatalf("후보 폐기 이후 실제 복제본: %+v", observed.Docker)
	}
}

func find(t *testing.T, ctx context.Context, n node, cmd releases.Command) endpoint {
	t.Helper()
	observed := must(n.executor.Observe(ctx, n.target.Ref, cmd.Token.Resource))
	for _, item := range observed.Docker {
		if item.Running && item.RevisionID == cmd.Desired.ID && item.ImageDigest == cmd.Desired.Digest && item.RestartOrdinal == cmd.Ordinal {
			fresh := cmd.Previous != cmd.Desired || cmd.PreviousOrdinal != cmd.Ordinal
			observed, current := item.Resource, cmd.Token.Resource
			if observed.Fence == 0 || observed.Generation > current.Generation || observed.Fence > current.Fence ||
				(fresh && observed != current) {
				t.Fatalf("관측된 리비전의 생성 세대 또는 펜스 불일치: 관측 %+v, 작업 %+v", item, current)
			}
			return endpoint{node: n, replica: item}
		}
	}
	t.Fatalf("후보 복제본이 실제로 실행되지 않음: %+v", observed.Docker)
	return endpoint{}
}

func awaitHTTP(t *testing.T, ctx context.Context, target endpoint, revision releases.Revision) {
	t.Helper()
	ref, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	wait := time.NewTicker(30 * time.Millisecond)
	defer wait.Stop()
	for {
		got, err := target.get(ref, "/")
		if err == nil && got == revisionBody(revision.ID) {
			return
		}
		select {
		case <-ref.Done():
			t.Fatalf("후보 readiness 시간 초과: %q, %v", got, err)
		case <-wait.C:
		}
	}
}

func revisionBody(id work.ID) string { return "cn-r4b-" + strconv.Itoa(int(id[0])) + "\n" }

func awaitRelay(t *testing.T, ctx context.Context, client *http.Client) {
	t.Helper()
	probe, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		req := must(http.NewRequestWithContext(probe, http.MethodGet, "http://relay.invalid/healthz", nil))
		if res, err := client.Do(req); err == nil {
			_ = res.Body.Close()
			if res.StatusCode == http.StatusNoContent {
				return
			}
		}
		select {
		case <-probe.Done():
			t.Fatalf("DinD relay readiness: %v", probe.Err())
		case <-ticker.C:
		}
	}
}

type dindBackendTrace struct {
	ID            string `json:"id,omitempty"`
	Node          string `json:"node"`
	Revision      string `json:"revision"`
	Mode          string `json:"mode"`
	ExecCreateUS  int64  `json:"exec_create_us,omitempty"`
	ExecAttachUS  int64  `json:"exec_attach_us,omitempty"`
	ExecReadUS    int64  `json:"exec_read_us,omitempty"`
	ExecInspectUS int64  `json:"exec_inspect_us,omitempty"`
	Backend       string `json:"backend_timing,omitempty"`
	Stage         string `json:"stage"`
	TotalUS       int64  `json:"total_us"`
	Failed        bool   `json:"failed,omitempty"`
}

func (e endpoint) labName() string { return e.node.lab.Name }

func (e endpoint) get(ctx context.Context, path string) (string, error) {
	var trace dindBackendTrace
	return e.fetch(ctx, path, &trace)
}

func (e endpoint) fetch(ctx context.Context, path string, trace *dindBackendTrace) (string, error) {
	address := net.JoinHostPort(e.replica.Address, strconv.Itoa(int(e.replica.Port)))
	if e.node.relay == nil {
		trace.Mode = "docker-exec"
		return e.execProbe(ctx, address, path, trace)
	}
	trace.Mode = "resident-relay"
	trace.Stage = "relay_request"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+address+path, nil)
	if err != nil {
		return "", err
	}
	res, err := e.node.relay.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = res.Body.Close() }()
	trace.Backend = res.Header.Get("X-Fixture-Backend-Trace")
	trace.Stage = "relay_body"
	body, err := io.ReadAll(io.LimitReader(res.Body, 1024))
	if err != nil {
		return "", err
	}
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("relay upstream status %d", res.StatusCode)
	}
	trace.Stage = "complete"
	return string(body), nil
}

func (e endpoint) containerName() string {
	name := "cn-app-" + e.replica.Resource.ID.String() + "-" + e.replica.RevisionID.String()
	if e.replica.RestartOrdinal != 0 {
		name += "-" + strconv.FormatUint(e.replica.RestartOrdinal, 10)
	}
	return name
}

func (e endpoint) execProbe(ctx context.Context, address, path string, trace *dindBackendTrace) (string, error) {
	name := e.containerName()
	engine := e.node.engine
	trace.Stage = "exec_create"
	stageStart := time.Now()
	exec, err := engine.ExecCreate(ctx, name, client.ExecCreateOptions{
		Cmd:          []string{"/bin/busybox", "wget", "-T", "2", "-qO-", "http://" + address + path},
		AttachStdout: true, AttachStderr: true,
	})
	trace.ExecCreateUS = time.Since(stageStart).Microseconds()
	if err != nil {
		return "", err
	}
	trace.Stage = "exec_attach"
	stageStart = time.Now()
	stream, err := engine.ExecAttach(ctx, exec.ID, client.ExecAttachOptions{})
	trace.ExecAttachUS = time.Since(stageStart).Microseconds()
	if err != nil {
		return "", err
	}
	defer stream.Close()
	if deadline, ok := ctx.Deadline(); ok {
		if err := stream.Conn.SetDeadline(deadline); err != nil {
			return "", err
		}
	}
	var body, diagnostics bytes.Buffer
	trace.Stage = "exec_read"
	stageStart = time.Now()
	_, err = stdcopy.StdCopy(&body, &diagnostics, io.LimitReader(stream.Reader, 1024))
	trace.ExecReadUS = time.Since(stageStart).Microseconds()
	if err != nil {
		return "", err
	}
	trace.Stage = "exec_inspect"
	stageStart = time.Now()
	status, err := engine.ExecInspect(ctx, exec.ID, client.ExecInspectOptions{})
	trace.ExecInspectUS = time.Since(stageStart).Microseconds()
	if err != nil {
		return "", err
	}
	if status.ExitCode != 0 {
		return "", fmt.Errorf("wget 종료 상태 %d: %s", status.ExitCode, diagnostics.String())
	}
	trace.Stage = "complete"
	return body.String(), nil
}

func assertServing(t *testing.T, ctx context.Context, proxy *edge, revisions ...releases.Revision) {
	t.Helper()
	for i, backend := range proxy.backends {
		want := revisions[min(i, len(revisions)-1)]
		if got := must(backend.get(ctx, "/")); got != revisionBody(want.ID) {
			t.Fatalf("백엔드 %d 응답: %q", i, got)
		}
	}
}

type loadStats struct {
	requests              atomic.Uint64
	failed                atomic.Uint64
	mu                    sync.Mutex
	firstStart, lastStart time.Time
	samples               []requestSample
}

type requestSample struct {
	ID           uint64    `json:"id"`
	Due          time.Time `json:"due"`
	ConnectionUS int64     `json:"edge_connection_us,omitempty"`
	WroteUS      int64     `json:"edge_request_us,omitempty"`
	FirstByteUS  int64     `json:"edge_first_byte_us,omitempty"`
	Started      time.Time `json:"started"`
	Finished     time.Time `json:"finished"`
	Status       int       `json:"status"`
	Revision     string    `json:"revision,omitempty"`
	Error        string    `json:"error,omitempty"`
}

func (s *loadStats) record(sample requestSample) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.samples = append(s.samples, sample)
	if s.firstStart.IsZero() || sample.Started.Before(s.firstStart) {
		s.firstStart = sample.Started
	}
	if sample.Started.After(s.lastStart) {
		s.lastStart = sample.Started
	}
}

func beginLoad(ctx context.Context, client *http.Client, url string) (func(), *loadStats) {
	var stats loadStats
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		ticker := time.NewTicker(time.Second / 20)
		defer ticker.Stop()
		defer close(done)
		var group sync.WaitGroup
		defer group.Wait()
		for {
			select {
			case <-stop:
				return
			case <-ctx.Done():
				return
			case due := <-ticker.C:
				group.Go(func() {
					id := stats.requests.Add(1)
					sample := request(ctx, client, url, id, due)
					if sample.Error != "" {
						stats.failed.Add(1)
					}
					stats.record(sample)
				})
			}
		}
	}()
	return sync.OnceFunc(func() { close(stop); <-done }), &stats
}

func request(ctx context.Context, client *http.Client, url string, id uint64, due time.Time) (sample requestSample) {
	sample.ID, sample.Due, sample.Started = id, due, time.Now()
	var connected, wrote, firstByte atomic.Int64
	defer func() {
		sample.ConnectionUS, sample.WroteUS, sample.FirstByteUS = connected.Load(), wrote.Load(), firstByte.Load()
	}()
	defer func() { sample.Finished = time.Now() }()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	trace := &httptrace.ClientTrace{
		GotConn:              func(httptrace.GotConnInfo) { connected.Store(time.Since(sample.Started).Microseconds()) },
		WroteRequest:         func(httptrace.WroteRequestInfo) { wrote.Store(time.Since(sample.Started).Microseconds()) },
		GotFirstResponseByte: func() { firstByte.Store(time.Since(sample.Started).Microseconds()) },
	}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, url, nil)
	if err != nil {
		sample.Error = err.Error()
		return sample
	}
	req.Header.Set("X-Fixture-Request", strconv.FormatUint(id, 10))
	response, err := client.Do(req)
	if err != nil {
		sample.Error = err.Error()
		return sample
	}
	defer func() { _ = response.Body.Close() }()
	sample.Status = response.StatusCode
	body, err := io.ReadAll(io.LimitReader(response.Body, 128))
	sample.Revision = strings.TrimSpace(string(body))
	if err != nil {
		sample.Error = err.Error()
	} else if sample.Status != http.StatusOK {
		sample.Error = response.Status
	}
	return sample
}

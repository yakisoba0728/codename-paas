package docker

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/moby/moby/client"
)

type exchange struct {
	method string
	path   string
	status int
	body   string
	check  func(*http.Request)
}

type scriptedEngine struct {
	t     *testing.T
	steps []exchange
}

func (e *scriptedEngine) RoundTrip(req *http.Request) (*http.Response, error) {
	e.t.Helper()
	if len(e.steps) == 0 {
		e.t.Fatalf("예상하지 않은 Docker API 호출: %s %s", req.Method, req.URL.Path)
	}
	step := e.steps[0]
	e.steps = e.steps[1:]
	if req.Method != step.method || strings.TrimPrefix(req.URL.Path, "/v1.57") != step.path {
		e.t.Fatalf("Docker API 호출: %s %s, 기대: %s %s", req.Method, req.URL.Path, step.method, step.path)
	}
	if step.check != nil {
		step.check(req)
	}
	return &http.Response{
		StatusCode: step.status, Body: io.NopCloser(strings.NewReader(step.body)), Header: make(http.Header),
	}, nil
}

func fakeExecutor(t *testing.T, steps ...exchange) *Executor {
	t.Helper()
	transport := &scriptedEngine{t: t, steps: steps}
	engine, err := client.New(client.WithHost("unix:///unused.sock"), client.WithAPIVersion("1.57"), client.WithHTTPClient(&http.Client{Transport: transport}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := engine.Close(); err != nil {
			t.Error(err)
		}
		if len(transport.steps) != 0 {
			t.Errorf("미호출 Docker API: %+v", transport.steps)
		}
	})
	input := testPlacement()
	executor, err := New(engine, input.Docker.InstallationID, input.Target)
	if err != nil {
		t.Fatal(err)
	}
	return executor
}

func testPlacement() runtime.ResolvedPlacement {
	return runtime.ResolvedPlacement{
		Target:        work.TargetRef{Kind: work.RuntimeDocker, TargetID: work.ID{1}, AgentID: work.ID{2}},
		Resource:      work.ResourceRef{ID: work.ID{3}, Generation: 1, Fence: 1},
		ApplicationID: work.ID{4}, RevisionID: work.ID{5}, ImageDigest: work.Digest{6},
		Docker: &runtime.DockerPlacement{
			InstallationID: work.ID{7}, OrganizationID: work.ID{8}, EnvironmentID: work.ID{9},
			Operation: runtime.DockerEnsure, Repository: "docker.io/library/example", Port: 8080, Replicas: 1,
		},
	}
}

func envelope(t *testing.T, input runtime.ResolvedPlacement) runtime.VerifiedEnvelope {
	t.Helper()
	action, err := runtime.NewDockerAction(input)
	if err != nil {
		t.Fatal(err)
	}
	env, err := runtime.BindVerifiedEnvelope(work.WorkKey{
		InstallationID: input.Docker.InstallationID, OrganizationID: input.Docker.OrganizationID,
		OperationID: work.ID{9}, TargetID: input.Target.TargetID, Step: 1,
	}, input.Target, action, work.Digest{1})
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func get(path, body string) exchange {
	return exchange{method: "GET", path: path, status: 200, body: body}
}

func mutate(method, path, body string) exchange {
	return exchange{method: method, path: path, status: 200, body: body}
}

func engineVersion() exchange { return get("/version", `{"Version":"29.10.1","Os":"linux"}`) }

func inspectedImage(ref string) exchange {
	return get("/images/"+ref+"/json", encode(map[string]any{
		"Id": "image-id", "Os": "linux", "RepoDigests": []string{ref}, "Config": map[string]any{},
	}))
}

func missingImage(ref string) exchange {
	return exchange{method: "GET", path: "/images/" + ref + "/json", status: 404, body: `{"message":"not found"}`}
}

func containerList(in runtime.ResolvedPlacement, id string) exchange {
	return get("/containers/json", encode([]map[string]any{{"Id": id, "Names": []string{"/" + containerName(in)}, "Labels": containerLabels(in)}}))
}

func inspectFixture(in runtime.ResolvedPlacement, id, state string, labels map[string]string) exchange {
	return get("/containers/"+id+"/json", encode(map[string]any{
		"Id": id, "Name": "/" + containerName(in), "Image": "image-id", "Config": map[string]any{"Labels": labels},
		"State": map[string]any{"Status": state, "Running": state == "running"},
		"NetworkSettings": map[string]any{"Networks": map[string]any{
			networkName(in): map[string]any{"NetworkID": "network-id", "IPAddress": "172.19.0.2"},
		}},
	}))
}

func networkList(in runtime.ResolvedPlacement) exchange {
	return get("/networks", encode([]map[string]any{{"Id": "network-id", "Name": networkName(in)}}))
}

func inspectNetworkFixture(in runtime.ResolvedPlacement, internal bool) exchange {
	return get("/networks/network-id", encode(map[string]any{
		"Id": "network-id", "Name": networkName(in), "Driver": "bridge", "Scope": "local",
		"Internal": internal, "Labels": scope(in), "Options": map[string]string{gatewayMode: "isolated"},
	}))
}

func volumeFixture(in runtime.ResolvedPlacement) map[string]any {
	claim := in.Docker.Volumes[0].ClaimID
	return map[string]any{"Name": volumeName(claim), "Driver": "local", "Scope": "local", "Labels": volumeLabels(in, claim)}
}

func volumeList(in runtime.ResolvedPlacement) exchange {
	return get("/volumes", encode(map[string]any{"Volumes": []any{volumeFixture(in)}}))
}

func encode(v any) string {
	data, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(data)
}

func assertApply(t *testing.T, e *Executor, in runtime.ResolvedPlacement, outcome runtime.Outcome, expected error) {
	t.Helper()
	report, err := e.Apply(t.Context(), envelope(t, in))
	if !errors.Is(err, expected) || report.Outcome != outcome || report.Resource != in.Resource {
		t.Fatalf("Apply = %+v, %v", report, err)
	}
}

func TestEnsurePullsByDigestAndCreatesHardenedContainer(t *testing.T) {
	in := testPlacement()
	ref := imageReference(in)
	pull := mutate("POST", "/images/create", "{\"status\":\"done\"}\n")
	pull.check = func(r *http.Request) {
		q := r.URL.Query()
		if q.Get("fromImage") != in.Docker.Repository || q.Get("tag") != "sha256:"+in.ImageDigest.String() {
			t.Fatalf("digest 고정 pull 인자 불일치: %s", r.URL.RawQuery)
		}
	}
	create := mutate("POST", "/containers/create", `{"Id":"current"}`)
	create.check = func(r *http.Request) {
		var req struct {
			User       string
			Image      string
			HostConfig struct {
				ReadonlyRootfs bool
				Privileged     bool
				CapDrop        []string
				PortBindings   map[string]any
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatal(err)
		}
		if req.User != "65532:65532" || req.Image != "image-id" ||
			!req.HostConfig.ReadonlyRootfs || req.HostConfig.Privileged ||
			strings.Join(req.HostConfig.CapDrop, ",") != "ALL" || len(req.HostConfig.PortBindings) != 0 {
			t.Fatalf("컨테이너 보안 설정 불일치: %+v", req)
		}
	}
	e := fakeExecutor(t, engineVersion(), get("/containers/json", "[]"), get("/containers/json", "[]"),
		get("/networks", "[]"), missingImage(ref), pull, inspectedImage(ref),
		mutate("POST", "/networks/create", `{"Id":"network-id"}`), networkList(in), inspectNetworkFixture(in, true),
		create, inspectFixture(in, "current", "created", containerLabels(in)),
		mutate("POST", "/containers/current/start", ""), inspectFixture(in, "current", "running", containerLabels(in)))
	assertApply(t, e, in, runtime.OutcomeObserved, nil)
}

func TestEnsureReplacesOnlyPinnedWriter(t *testing.T) {
	in := testPlacement()
	in.Docker.Volumes = []runtime.DockerVolume{{ClaimID: work.ID{11}, PinnedTargetID: in.Target.TargetID, MountPath: "/data"}}
	in.Resource.Generation, in.Resource.Fence = 2, 2
	prior := in
	prior.Resource.Generation, prior.Resource.Fence, prior.RevisionID = 1, 1, work.ID{12}
	e := fakeExecutor(t, engineVersion(), containerList(prior, "prior"),
		inspectFixture(prior, "prior", "running", containerLabels(prior)), get("/containers/json", "[]"),
		networkList(in), inspectNetworkFixture(in, true),
		volumeList(in), containerList(prior, "prior"),
		inspectFixture(prior, "prior", "running", containerLabels(prior)),
		inspectedImage(imageReference(in)), mutate("POST", "/volumes/create", encode(volumeFixture(in))),
		mutate("POST", "/containers/prior/stop", ""), inspectFixture(prior, "prior", "exited", containerLabels(prior)),
		mutate("POST", "/containers/create", `{"Id":"current"}`),
		inspectFixture(in, "current", "created", containerLabels(in)),
		mutate("POST", "/containers/current/start", ""), inspectFixture(in, "current", "running", containerLabels(in)))
	assertApply(t, e, in, runtime.OutcomeObserved, nil)
}

func TestImagePullStreamFailureIsRedacted(t *testing.T) {
	in := testPlacement()
	ref := imageReference(in)
	e := fakeExecutor(t, missingImage(ref), mutate("POST", "/images/create", "{\"errorDetail\":{\"message\":\"sensitive internal detail\"},\"error\":\"sensitive internal detail\"}\n"))
	if _, err := e.resolveImage(t.Context(), ref); !errors.Is(err, errcode.RUN002) || err.Error() != "E-RUN-002" {
		t.Fatalf("pull 오류 분류: %v", err)
	}
}

func TestObserveAndRetire(t *testing.T) {
	in := testPlacement()
	in.Docker.Operation = runtime.DockerRetire
	list := containerList(in, "current")
	running := inspectFixture(in, "current", "running", containerLabels(in))
	e := fakeExecutor(t, list, running, engineVersion(), list, running, list, running,
		mutate("POST", "/containers/current/stop", ""), inspectFixture(in, "current", "exited", containerLabels(in)),
		mutate("DELETE", "/containers/current", ""))
	observation, err := e.Observe(t.Context(), in.Target, in.Resource)
	if err != nil || observation.Ready || observation.RevisionID != in.RevisionID ||
		len(observation.Docker) != 1 || observation.Docker[0].Address != "172.19.0.2" || !observation.Docker[0].Running {
		t.Fatalf("관측 불일치: %+v, %v", observation, err)
	}
	assertApply(t, e, in, runtime.OutcomeObserved, nil)
}

func TestRemoveUnusedOwnedStorage(t *testing.T) {
	t.Run("volume", func(t *testing.T) {
		in := testPlacement()
		in.Docker.Operation = runtime.DockerRemoveVolume
		in.Docker.Volumes = []runtime.DockerVolume{{ClaimID: work.ID{11}, PinnedTargetID: in.Target.TargetID, MountPath: "/data"}}
		e := fakeExecutor(t, engineVersion(), get("/containers/json", "[]"), volumeList(in),
			get("/containers/json", "[]"), mutate("DELETE", "/volumes/"+volumeName(in.Docker.Volumes[0].ClaimID), ""))
		assertApply(t, e, in, runtime.OutcomeObserved, nil)
	})
	t.Run("network", func(t *testing.T) {
		in := testPlacement()
		in.Docker.Operation = runtime.DockerRemoveNetwork
		e := fakeExecutor(t, engineVersion(), get("/containers/json", "[]"), networkList(in),
			inspectNetworkFixture(in, true), get("/containers/json", "[]"), mutate("DELETE", "/networks/network-id", ""))
		assertApply(t, e, in, runtime.OutcomeObserved, nil)
	})
}

func TestRejectedAndUnknownEffects(t *testing.T) {
	in := testPlacement()
	list := get("/containers/json", "[]")
	prior := in
	prior.Resource.Fence++
	foreign := inspectFixture(in, "foreign", "running", nil)
	tests := []struct {
		name    string
		want    error
		outcome runtime.Outcome
		script  []exchange
	}{
		{"foreign name", errcode.RES002, runtime.OutcomeRejected, []exchange{
			engineVersion(), list, containerList(in, "foreign"), foreign,
		}},
		{"stale work", errcode.AGENT003, runtime.OutcomeRejected, []exchange{
			engineVersion(), containerList(prior, "current"), inspectFixture(prior, "current", "running", containerLabels(prior)),
		}},
		{"network drift", errcode.RES002, runtime.OutcomeRejected, []exchange{
			engineVersion(), list, list, networkList(in), inspectNetworkFixture(in, false),
		}},
		{"unsupported engine", errcode.RUN001, runtime.OutcomeRejected, []exchange{
			get("/version", `{"Version":"28.0.0","Os":"linux"}`),
		}},
		{"unknown start effect", errcode.WORK002, runtime.OutcomeUnknown, []exchange{
			engineVersion(), list, list, networkList(in), inspectNetworkFixture(in, true),
			inspectedImage(imageReference(in)), mutate("POST", "/containers/create", `{"Id":"current"}`),
			inspectFixture(in, "current", "created", containerLabels(in)),
			{method: "POST", path: "/containers/current/start", status: 500, body: `{"message":"untrusted runtime error"}`},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertApply(t, fakeExecutor(t, tt.script...), in, tt.outcome, tt.want)
		})
	}
}

func TestInvalidBindingsDoNotCallEngine(t *testing.T) {
	in := testPlacement()
	e := fakeExecutor(t)
	if _, err := e.Apply(t.Context(), runtime.VerifiedEnvelope{}); !errors.Is(err, errcode.RUN002) {
		t.Fatalf("검증 봉투 오류: %v", err)
	}
	in.Docker.OrganizationID = work.ID{88}
	env := envelope(t, in)
	in.Docker.InstallationID = work.ID{89}
	wrong := envelope(t, in)
	if _, err := e.Apply(t.Context(), wrong); !errors.Is(err, errcode.RUN002) {
		t.Fatal(err)
	}
	badTarget := env.Target()
	badTarget.AgentID = work.ID{99}
	if _, err := e.Observe(t.Context(), badTarget, env.Action().Resource()); !errors.Is(err, errcode.RUN002) {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if !errors.Is(unknown(ctx), context.Canceled) {
		t.Fatal("취소가 전파되지 않음")
	}
}

func TestRepeatedEnsureKeepsExistingRevision(t *testing.T) {
	in := testPlacement()
	item := inspectFixture(in, "current", "running", containerLabels(in))
	list := containerList(in, "current")
	e := fakeExecutor(t, engineVersion(), list, item, list, item, networkList(in), inspectNetworkFixture(in, true),
		inspectedImage(imageReference(in)), item)
	assertApply(t, e, in, runtime.OutcomeObserved, nil)
}

func TestRemoveForeignVolumeDoesNotMutate(t *testing.T) {
	in := testPlacement()
	in.Docker.Operation = runtime.DockerRemoveVolume
	in.Docker.Volumes = []runtime.DockerVolume{{ClaimID: work.ID{11}, PinnedTargetID: in.Target.TargetID, MountPath: "/data"}}
	foreign := volumeFixture(in)
	foreign["Labels"] = map[string]string{ownerLabel: work.ID{12}.String()}
	e := fakeExecutor(t, engineVersion(), get("/containers/json", "[]"),
		get("/volumes", encode(map[string]any{"Volumes": []any{foreign}})))
	assertApply(t, e, in, runtime.OutcomeRejected, errcode.RES002)
}

func TestRejectsImplicitImageVolume(t *testing.T) {
	in := testPlacement()
	ref := imageReference(in)
	e := fakeExecutor(t, get("/images/"+ref+"/json", encode(map[string]any{
		"Id": "image-id", "Os": "linux", "RepoDigests": []string{ref},
		"Config": map[string]any{"Volumes": map[string]any{"/unapproved": map[string]any{}}},
	})))
	if _, err := e.resolveImage(t.Context(), ref); !errors.Is(err, errcode.RUN002) {
		t.Fatalf("묵시적 볼륨 거부 결과: %v", err)
	}
}

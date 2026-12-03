package docker

import (
	"context"
	"encoding/json"
	"testing"

	swarmexec "github.com/codename-dev/codename/internal/adapters/swarm"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/moby/moby/api/types/container"
)

func TestR3VDockerErrorCodes(t *testing.T) {
	in := testPlacement()
	e := fakeExecutor(t)
	k := runtime.KubernetesRevision{Ref: in.Resource, RevisionID: in.RevisionID, Repository: "registry.example/app", Digest: in.ImageDigest, Port: 80, Replicas: 1}
	env, err := runtime.BindVerifiedEnvelope(work.WorkKey{InstallationID: in.Docker.InstallationID, OrganizationID: in.Docker.OrganizationID, OperationID: work.ID{9}, TargetID: in.Target.TargetID}, in.Target, k, work.Digest{1})
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := e.Apply(t.Context(), env)
	t.Logf("D executor given a Kubernetes action: receipt.Code=%q errcode.Of=%s", receipt.Code, errcode.Of(err))
	if errcode.Of(err) != errcode.RUN001 {
		t.Errorf("other-runtime action on D: %s, want E-RUN-001 (D-060 다른 런타임용 동작)", errcode.Of(err))
	}
	wrong := in.Target
	wrong.AgentID = work.ID{99}
	action, _ := runtime.NewDockerAction(in)
	env2, err := runtime.BindVerifiedEnvelope(work.WorkKey{InstallationID: in.Docker.InstallationID, OrganizationID: in.Docker.OrganizationID, OperationID: work.ID{9}, TargetID: in.Target.TargetID}, wrong, action, work.Digest{1})
	if err != nil {
		t.Fatal(err)
	}
	receipt, err = e.Apply(t.Context(), env2)
	t.Logf("D executor given an envelope for another agent: receipt.Code=%q errcode.Of=%s", receipt.Code, errcode.Of(err))
	if errcode.Of(err) != errcode.AGENT003 {
		t.Errorf("envelope target mismatch on D: %s, want E-AGENT-003 (D-060: 봉투의 대상 불일치)", errcode.Of(err))
	}
	_, err = (swarmexec.Executor{}).Capabilities(t.Context(), runtime.TargetRef{Kind: work.RuntimeDocker, TargetID: work.ID{1}, AgentID: work.ID{2}})
	t.Logf("Swarm Capabilities for a Docker target: %s", errcode.Of(err))
	if errcode.Of(err) != errcode.RUN001 {
		t.Errorf("Swarm given another runtime's target: %s, want E-RUN-001 (B.6.12 78행)", errcode.Of(err))
	}
}

func TestR3VDockerBothPointerFields(t *testing.T) {
	in := testPlacement()
	in.Kubernetes = &runtime.KubernetesPlacement{Repository: "registry.example/app", Port: 80, Replicas: 1, Hostname: "a.example", FixedNode: "n1"}
	_, err := runtime.NewDockerAction(in)
	t.Logf("NewDockerAction with Kubernetes spec also set: err=%v", err)
	if err == nil {
		t.Errorf("Docker action accepted a placement that also carries a Kubernetes spec")
	}
}

func TestEnvelopeOrganizationMismatchDoesNotCallEngine(t *testing.T) {
	in := testPlacement()
	e := fakeExecutor(t)
	key := envelope(t, in).Key()
	key.OrganizationID = work.ID{99}
	action, err := runtime.NewDockerAction(in)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := runtime.BindVerifiedEnvelope(key, in.Target, action, work.Digest{1})
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := e.Apply(t.Context(), signed)
	if errcode.Of(err) != errcode.RUN002 || receipt.Outcome != runtime.OutcomeRejected || receipt.Code != string(errcode.RUN002) {
		t.Fatalf("다른 조직의 봉투 수락: %+v, %v", receipt, err)
	}
}

func TestWriterInspectionRejectsTwoRunningAttachments(t *testing.T) {
	in := testPlacement()
	first := containerLabels(in)
	second := containerLabels(in)
	list := get("/containers/json", encode([]map[string]any{
		{"Id": "current", "Labels": first},
		{"Id": "prior", "Labels": second},
	}))
	e := fakeExecutor(t, list,
		inspectFixture(in, "current", "running", first),
		inspectFixture(in, "prior", "running", second))
	_, err := e.volumeWriter(t.Context(), in, "claim", "current")
	if errcode.Of(err) != errcode.RES002 {
		t.Fatalf("두 실행 중 writer에 대한 판단: %v", err)
	}
}

func TestWriterInspectionRechecksAttachmentOwnership(t *testing.T) {
	in := testPlacement()
	e := fakeExecutor(t, containerList(in, "foreign"), inspectFixture(in, "foreign", "running", nil))
	_, err := e.volumeWriter(t.Context(), in, "claim", "")
	if errcode.Of(err) != errcode.RES002 {
		t.Fatalf("목록과 inspect의 소유가 다른 컨테이너에 대한 판단: %v", err)
	}
}

func TestInterruptedWriterStartRestoresPriorWriter(t *testing.T) {
	in := testPlacement()
	prior := in
	prior.RevisionID = work.ID{9}
	e := fakeExecutor(t,
		mutate("POST", "/containers/prior/stop", ""), inspectFixture(prior, "prior", "exited", containerLabels(prior)),
		exchange{method: "POST", path: "/containers/current/start", status: 500},
		mutate("POST", "/containers/current/stop", ""), inspectFixture(in, "current", "exited", containerLabels(in)),
		mutate("DELETE", "/containers/current", ""), mutate("POST", "/containers/prior/start", ""))
	var current container.InspectResponse
	if err := json.Unmarshal([]byte(inspectFixture(in, "current", "created", containerLabels(in)).body), &current); err != nil {
		t.Fatal(err)
	}
	if err := e.cutover(t.Context(), in, current, "network-id", "image-id", []string{"prior"}); errcode.Of(err) != errcode.WORK002 {
		t.Fatalf("writer 시작 실패 분류: %v", err)
	}
}

func TestObservationRequiresEvidenceForCurrentRevision(t *testing.T) {
	in := testPlacement()
	replica := runtime.DockerReplica{RevisionID: in.RevisionID}
	e := fakeExecutor(t)
	evidence := runtime.PublicProbe{
		Connectivity: runtime.Connectivity{Reachable: true},
		TLSValid:     true, StatusCode: 404, Revision: in.RevisionID,
	}
	e.readiness = func(context.Context, runtime.DockerReplica) (runtime.PublicProbe, error) { return evidence, nil }
	if !e.ready(t.Context(), replica) {
		t.Fatal("현재 리비전의 검증된 404 응답을 준비로 보지 않음")
	}
	evidence.Revision = work.ID{99}
	if e.ready(t.Context(), replica) {
		t.Fatal("다른 리비전의 응답을 준비로 봄")
	}
	evidence.Revision, evidence.StatusCode = in.RevisionID, 500
	if e.ready(t.Context(), replica) {
		t.Fatal("500 응답을 준비로 봄")
	}
}

func TestRegistryErrorUsesStructuredCode(t *testing.T) {
	for status, wanted := range map[int]errcode.Code{
		401: errcode.AUTH001, 403: errcode.AUTH002, 404: errcode.RES001, 502: errcode.WORK002,
	} {
		in := testPlacement()
		ref := imageReference(in)
		body := encode(map[string]any{"errorDetail": map[string]any{"code": status, "message": "sensitive detail"}}) + "\n"
		e := fakeExecutor(t, mutate("POST", "/images/create", body))
		if err := e.pullImage(t.Context(), ref); errcode.Of(err) != wanted || err.Error() != string(wanted) {
			t.Fatalf("레지스트리 상태 %d 분류: %v, 기대 %s", status, err, wanted)
		}
	}
}

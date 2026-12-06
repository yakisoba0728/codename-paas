package docker

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/moby/moby/api/types/container"
)

func TestRestartOrdinalChangesSpecDigest(t *testing.T) {
	input := runtime.ResolvedPlacement{Resource: work.ResourceRef{ID: work.ID{1}}, RevisionID: work.ID{2},
		ImageDigest: work.Digest{3}, Docker: &runtime.DockerPlacement{Repository: "example.test/app", Port: 8080}}
	original := specDigest(input)
	for i := uint64(1); i <= 2; i++ {
		input.RestartOrdinal = i
		if specDigest(input) == original {
			t.Fatalf("순번 %d가 스펙 digest에 반영되지 않음", i)
		}
		if got := containerLabels(input)[instanceLabel]; got != strconv.FormatUint(i, 10) {
			t.Fatalf("인스턴스 라벨 = %q", got)
		}
	}
}

func TestSameOrdinalConvergesAndNextOrdinalReplaces(t *testing.T) {
	input := testPlacement()
	input.RestartOrdinal = 1
	input.Docker.Readiness.Interval = time.Millisecond
	observed := runtime.AppliedResource{RevisionID: input.RevisionID, RestartOrdinal: 1}
	item := inspectFixture(input, "current", "running", containerLabels(input))
	e := fakeExecutor(t, containerList(input, "current"), item, networkList(input), inspectNetworkFixture(input, true),
		inspectedImage(imageReference(input)), item, item)
	e.readiness = func(_ context.Context, item runtime.DockerReplica) (runtime.PublicProbe, error) {
		return runtime.PublicProbe{Revision: item.RevisionID, StatusCode: 200, TLSValid: true,
			Connectivity: runtime.Connectivity{Reachable: true}}, nil
	}
	if err := e.ensureRevision(t.Context(), input, observed, secretvalue.Value{}, nil); err != nil {
		t.Fatal(err)
	}

	input.RestartOrdinal++
	item = inspectFixture(input, "replacement", "running", containerLabels(input))
	replacement := fakeExecutor(t, get("/containers/json", "[]"), networkList(input), inspectNetworkFixture(input, true),
		inspectedImage(imageReference(input)), mutate("POST", "/containers/create", `{"Id":"replacement"}`),
		inspectFixture(input, "replacement", "created", containerLabels(input)),
		mutate("POST", "/containers/replacement/start", ""), item, item, item)
	calls := 0
	replacement.readiness = func(ctx context.Context, item runtime.DockerReplica) (runtime.PublicProbe, error) {
		calls++
		if calls == 1 {
			return runtime.PublicProbe{StatusCode: 503}, nil
		}
		return e.readiness(ctx, item)
	}
	if err := replacement.ensureRevision(t.Context(), input, observed, secretvalue.Value{}, nil); err != nil || calls != 2 {
		t.Fatalf("교체 준비 검사 결과: %v, 탐침 %d회", err, calls)
	}
}

func TestStatefulRestartRestoresRunningInstanceOnStartFailure(t *testing.T) {
	old := testPlacement()
	old.Docker.Availability = "stateful"
	input := old
	input.RestartOrdinal = 1
	observed := runtime.AppliedResource{RevisionID: old.RevisionID}
	oldRunning := inspectFixture(old, "prior", "running", containerLabels(old))
	e := fakeExecutor(t, get("/containers/json", "[]"), networkList(input), inspectNetworkFixture(input, true),
		containerList(old, "prior"), oldRunning, inspectedImage(imageReference(input)),
		mutate("POST", "/containers/create", `{"Id":"failed"}`), inspectFixture(input, "failed", "created", containerLabels(input)),
		mutate("POST", "/containers/prior/stop", ""), inspectFixture(old, "prior", "exited", containerLabels(old)),
		exchange{method: "POST", path: "/containers/failed/start", status: 500},
		mutate("POST", "/containers/failed/stop", ""), inspectFixture(input, "failed", "exited", containerLabels(input)),
		mutate("DELETE", "/containers/failed", ""), mutate("POST", "/containers/prior/start", ""), oldRunning)
	if err := e.ensureRevision(t.Context(), input, observed, secretvalue.Value{}, nil); !errors.Is(err, errcode.RUN002) {
		t.Fatalf("기존 인스턴스 복구 후 결과: %v", err)
	}
}

func TestRestartSortsAppliedInstanceFirst(t *testing.T) {
	revision := work.ID{3}
	items := []runtime.DockerReplica{
		{RevisionID: work.ID{4}},
		{RevisionID: revision, RestartOrdinal: 1},
		{RevisionID: revision, RestartOrdinal: 2},
		{RevisionID: revision},
	}
	sortReplicas(items, runtime.AppliedResource{RevisionID: revision, RestartOrdinal: 2})
	if items[0].RestartOrdinal != 2 || items[1].RestartOrdinal != 0 || items[2].RestartOrdinal != 1 ||
		items[3].RevisionID != (work.ID{4}) {
		t.Fatalf("적용 인스턴스 우선 순서: %+v", items)
	}
}

func TestRestartProbeUsesContainerHealthWithoutUplink(t *testing.T) {
	e := fakeExecutor(t)
	item := container.InspectResponse{State: &container.State{Running: true}}
	replica := runtime.DockerReplica{Address: "10.0.0.2", Port: 8080}
	if e.probeRevision(t.Context(), item, replica, runtime.BackendHealth{}) {
		t.Fatal("container without readiness evidence was accepted")
	}
	item.State.Health = &container.Health{Status: container.Healthy}
	if !e.probeRevision(t.Context(), item, replica, runtime.BackendHealth{}) {
		t.Fatal("healthy container was rejected")
	}
}

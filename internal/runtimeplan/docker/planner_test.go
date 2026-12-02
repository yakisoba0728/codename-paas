package docker_test

import (
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/runtimeplan/docker"
)

func placement() runtime.ResolvedPlacement {
	return runtime.ResolvedPlacement{
		Resource:      work.ResourceRef{ID: work.ID{1}, Generation: 2, Fence: 3},
		Target:        work.TargetRef{Kind: work.RuntimeDocker, TargetID: work.ID{2}, AgentID: work.ID{3}},
		ApplicationID: work.ID{4}, RevisionID: work.ID{5}, ImageDigest: work.Digest{6},
		Docker: &runtime.DockerPlacement{
			InstallationID: work.ID{7}, OrganizationID: work.ID{8}, EnvironmentID: work.ID{9},
			Operation: runtime.DockerEnsure, Repository: "docker.io/library/example", Port: 8080, Replicas: 1,
		},
	}
}

func pin(in *runtime.ResolvedPlacement) {
	in.Docker.Volumes = []runtime.DockerVolume{{ClaimID: work.ID{10}, PinnedTargetID: in.Target.TargetID, MountPath: "/data"}}
}

func TestDockerPlan(t *testing.T) {
	tests := []struct {
		name      string
		change    func(*runtime.ResolvedPlacement, *runtime.Observation)
		revision  work.ID
		digest    work.Digest
		operation runtime.DockerOperation
		want      error
	}{
		{name: "initial deployment", revision: work.ID{5}, digest: work.Digest{6}, operation: runtime.DockerEnsure},
		{name: "redeploy retains old until route cutover", change: func(_ *runtime.ResolvedPlacement, seen *runtime.Observation) {
			seen.RevisionID = work.ID{11}
		}, revision: work.ID{5}, digest: work.Digest{6}, operation: runtime.DockerEnsure},
		{name: "rollback uses known-good digest", change: func(in *runtime.ResolvedPlacement, seen *runtime.Observation) {
			seen.RevisionID = in.RevisionID
			in.RevisionID, in.ImageDigest = work.ID{11}, work.Digest{12}
		}, revision: work.ID{11}, digest: work.Digest{12}, operation: runtime.DockerEnsure},
		{name: "halt preserves revision", change: func(in *runtime.ResolvedPlacement, _ *runtime.Observation) {
			in.Docker.Operation = runtime.DockerStop
		}, revision: work.ID{5}, digest: work.Digest{6}, operation: runtime.DockerStop},
		{name: "single pinned writer", change: func(in *runtime.ResolvedPlacement, _ *runtime.Observation) {
			pin(in)
		}, revision: work.ID{5}, digest: work.Digest{6}, operation: runtime.DockerEnsure},
		{name: "off pin rejected", change: func(in *runtime.ResolvedPlacement, _ *runtime.Observation) {
			pin(in)
			in.Docker.Volumes[0].PinnedTargetID = work.ID{11}
		}, want: errcode.RUN002},
		{name: "more than one writer rejected", change: func(in *runtime.ResolvedPlacement, _ *runtime.Observation) {
			pin(in)
			in.Docker.Replicas = 2
		}, want: errcode.RUN002},
		{name: "volume escape rejected", change: func(in *runtime.ResolvedPlacement, _ *runtime.Observation) {
			pin(in)
			in.Docker.Volumes[0].MountPath = "/data/../var/run"
		}, want: errcode.RUN002},
		{name: "tag rejected", change: func(in *runtime.ResolvedPlacement, _ *runtime.Observation) {
			in.Docker.Repository += ":latest"
		}, want: errcode.RUN002},
		{name: "stale fence rejected", change: func(_ *runtime.ResolvedPlacement, seen *runtime.Observation) {
			seen.Resource.Fence++
		}, want: errcode.AGENT003},
		{name: "foreign observation rejected", change: func(_ *runtime.ResolvedPlacement, seen *runtime.Observation) {
			seen.Target.AgentID = work.ID{11}
		}, want: errcode.RUN002},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := placement()
			seen := runtime.Observation{Resource: in.Resource, Target: in.Target}
			if tt.change != nil {
				tt.change(&in, &seen)
			}
			got, err := (docker.Planner{}).Plan(in, seen)
			if !errors.Is(err, tt.want) {
				t.Fatalf("계획 오류 = %v, 기대 = %v", err, tt.want)
			}
			if tt.want != nil {
				if len(got.Actions) != 0 {
					t.Fatal("거부된 배치에 대한 작업이 생성됨")
				}
				return
			}
			assertAction(t, got, tt.revision, tt.digest, tt.operation)
		})
	}
}

func assertAction(t *testing.T, plan runtime.RuntimePlan, revision work.ID, digest work.Digest, op runtime.DockerOperation) {
	t.Helper()
	if len(plan.Actions) != 1 {
		t.Fatalf("계획 작업 수 = %d", len(plan.Actions))
	}
	action, ok := plan.Actions[0].(runtime.DockerAction)
	if !ok {
		t.Fatalf("계획 작업 타입 = %T", plan.Actions[0])
	}
	got := action.Placement()
	if got.Resource != plan.Resource || got.Target != plan.Target ||
		got.RevisionID != revision || got.ImageDigest != digest || got.Docker.Operation != op {
		t.Fatalf("계획 작업 불일치: %+v", got)
	}
}

func TestValidateCapabilitiesAndCopy(t *testing.T) {
	in := placement()
	pin(&in)
	p := docker.Planner{}
	if got := p.Validate(in, runtime.CapabilitySet{Runtime: work.RuntimeKubernetes}); len(got) != 1 || got[0].Code != "E-RUN-001" {
		t.Fatalf("런타임 검사 결과: %+v", got)
	}
	unsupported := runtime.CapabilitySet{
		Runtime:     work.RuntimeDocker,
		Diagnostics: runtime.Diagnostics{{Code: "E-RUN-001", Field: "engine"}},
	}
	if got := p.Validate(in, unsupported); len(got) != 1 || got[0].Field != "engine" {
		t.Fatalf("Docker 능력 진단 누락: %+v", got)
	}
	in.Docker.Port = 0
	if got := p.Validate(in, unsupported); len(got) != 1 || got[0].Code != "E-RUN-002" {
		t.Fatalf("잘못된 배치의 진단 불일치: %+v", got)
	}
	in.Docker.Port = 8080
	plan, err := p.Plan(in, runtime.Observation{})
	if err != nil {
		t.Fatal(err)
	}
	in.Docker.Volumes[0].MountPath = "/data/unexpected"
	action := plan.Actions[0].(runtime.DockerAction)
	copyOfPlacement := action.Placement()
	copyOfPlacement.Docker.Volumes[0].MountPath = "/data/elsewhere"
	if action.Placement().Docker.Volumes[0].MountPath != "/data" {
		t.Fatal("입력이나 반환값 수정이 계획을 바꿈")
	}
}

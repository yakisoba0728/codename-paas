package workcodec

import (
	"errors"
	"testing"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
)

func TestRunBuildBoundToBuilderAndArtifact(t *testing.T) {
	envelope := &SignedEnvelope{
		InstallationId: workUID, OrgId: workUID, ProjectId: workUID, EnvironmentId: workUID,
		AgentId: workUID, TargetId: workUID, TargetKind: ServerTarget, Role: BuilderRole,
		OperationId: workUID, ResourceId: workUID, Step: 1,
		ResourceGeneration: 1, ResourceFence: 1,
		Scope: agentv1.WorkScope_WORK_SCOPE_ENVIRONMENT, SigningFormat: 1, Action: RunBuildWork, Input: buildWork(),
	}
	sealBuildFixture(t, envelope)
	bound, err := BindRunBuild(envelope)
	if err != nil || bound.Action().Kind() != work.ActionRunBuild || bound.Action().Resource().ID.String() != workUID {
		t.Fatalf("빌더 작업 결속 실패: %v", err)
	}
	incorrectRole := Clone(envelope)
	incorrectRole.Role = WorkloadRole
	sealBuildFixture(t, incorrectRole)
	incorrectArtifact := Clone(envelope)
	incorrectArtifact.ResourceId = "00000000-0000-4000-8000-000000000099"
	sealBuildFixture(t, incorrectArtifact)
	for _, invalid := range []*SignedEnvelope{incorrectRole, incorrectArtifact} {
		if _, err := BindRunBuild(invalid); !errors.Is(err, ErrWorkDenied) {
			t.Fatalf("결속되지 않은 빌더 작업 수락: %v", err)
		}
	}
}

func sealBuildFixture(t *testing.T, envelope *SignedEnvelope) {
	t.Helper()
	input, err := InputDigest(envelope.Input)
	if err != nil {
		t.Fatal(err)
	}
	envelope.InputDigest = input[:]
	digest, err := WorkDigest(envelope)
	if err != nil {
		t.Fatal(err)
	}
	envelope.WorkDigest = digest[:]
}

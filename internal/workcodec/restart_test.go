package workcodec

import (
	"testing"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
)

func TestRestartOrdinalBindsWorkDigest(t *testing.T) {
	input := new(agentv1.WorkInput)
	reflected := input.ProtoReflect()
	setSigningField(t, reflected, reflected.Descriptor().Fields().ByName("ensure_revision"), false)
	ensure := input.GetEnsureRevision()
	ensure.RestartOrdinal, ensure.KubernetesStage = 0, 0
	envelope := &SignedEnvelope{Action: agentv1.Action_ACTION_ENSURE_REVISION, Input: input}
	before, err := WorkDigest(envelope)
	if err != nil || !AllowsRestartInput(envelope, nil) {
		t.Fatalf("기본 순번 호환 실패: %v", err)
	}
	ensure.RestartOrdinal = 1
	after, err := WorkDigest(envelope)
	if err != nil || before == after {
		t.Fatalf("순번이 업무 digest에 결속되지 않음: %v", err)
	}
	if AllowsRestartInput(envelope, nil) || !AllowsRestartInput(envelope, []string{work.CapabilityRestart}) {
		t.Fatal("양수 순번의 능력 검사 불일치")
	}
	ensure.RestartOrdinal = 0
	ensure.KubernetesStage = agentv1.KubernetesRevisionStage_KUBERNETES_REVISION_STAGE_RESTART
	if AllowsRestartInput(envelope, nil) {
		t.Fatal("K 복구 단계에서 능력 검사 누락")
	}
}

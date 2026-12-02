package workcodec

import (
	"errors"
	"testing"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
)

func TestResourceConditionConversion(t *testing.T) {
	converted, err := ResourceCondition(agentv1.ResourceCondition_RESOURCE_CONDITION_ISOLATION_DEGRADED)
	if err != nil || converted != work.ResourceIsolationDegraded {
		t.Fatalf("got %v: %v", converted, err)
	}
	for _, condition := range []agentv1.ResourceCondition{0, 99} {
		if _, err := ResourceCondition(condition); !errors.Is(err, ErrNonCanonical) {
			t.Fatalf("accepted unrecognized condition %v: %v", condition, err)
		}
	}
}

func TestWorkKeyRejectsMismatchedAction(t *testing.T) {
	input := &agentv1.WorkInput{Action: &agentv1.WorkInput_EnsureVolume{EnsureVolume: &agentv1.EnsureVolume{}}}
	action, err := InputAction(input)
	if err != nil || action != work.ActionEnsureVolume {
		t.Fatalf("got %v: %v", action, err)
	}
	envelope := &agentv1.SignedEnvelope{Input: input, Action: agentv1.Action_ACTION_RUN_BUILD}
	if _, err := WorkKeyInput(envelope); err == nil {
		t.Fatal("work key accepted a different action")
	}
}

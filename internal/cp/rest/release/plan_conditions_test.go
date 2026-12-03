package release

import (
	"slices"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/ports"
)

// TestPlanConditionsShowFreshMFA marks a plan that a person must prove fresh MFA to apply while it can still be applied.
func TestPlanConditionsShowFreshMFA(t *testing.T) {
	for _, tc := range []struct {
		human, fresh bool
		phase        model.PlanPhase
		want         bool
	}{
		{true, true, model.PlanReady, true}, {true, true, model.PlanAwaitingApproval, true},
		{true, false, model.PlanReady, false}, {false, true, model.PlanReady, false}, {true, true, model.PlanApplied, false},
	} {
		conditions := planConditions(model.ChangePlan{Action: "planEnvironmentCreate", Phase: tc.phase},
			ports.PlanPresentation{FreshMFA: tc.fresh, CreatedAt: time.Now()}, tc.human)
		got := slices.ContainsFunc(conditions, func(condition server.Condition) bool {
			return condition.Type == "ApplyStepUpRequired" && condition.Status == "True"
		})
		if got != tc.want {
			t.Errorf("human=%t fresh=%t phase=%s: conditions %+v", tc.human, tc.fresh, tc.phase, conditions)
		}
	}
}

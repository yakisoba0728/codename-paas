package rest

import (
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/domain/policy"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/ports"
)

// R6ABV-001: every operation an AI toolset reaches is counted where it enters, the apply among them.
func TestAIRequestBudgets(t *testing.T) {
	want := map[string]ports.RequestBudget{
		"ai-read":  {Purpose: "ai-read", Limit: 120, Window: time.Minute},
		"ai-plan":  {Purpose: "ai-plan", Limit: 20, Window: time.Minute},
		"ai-apply": {Purpose: "ai-apply", Limit: 10, Window: 10 * time.Minute},
	}
	seen := map[string]int{}
	for _, exposed := range exposedOperations {
		rule, known := policy.Lookup(model.Action(exposed.id))
		budget, counted := aiRequestBudget(exposed.id)
		if known && len(rule.Toolsets) > 0 && !counted {
			t.Errorf("%s reaches an AI toolset without a request budget", exposed.id)
		}
		if counted && budget != want[budget.Purpose] {
			t.Errorf("%s budget %+v", exposed.id, budget)
		}
		seen[budget.Purpose]++
	}
	if budget, _ := aiRequestBudget("applyChangePlan"); budget != want["ai-apply"] || seen["ai-read"] == 0 || seen["ai-plan"] == 0 {
		t.Fatalf("apply budget %+v, counted operations %v", budget, seen)
	}
}

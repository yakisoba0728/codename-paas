// Package swarm implements the planning contract for Swarm before its preview.
package swarm

import (
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

type Planner struct{}

var _ runtime.RuntimePlanner = Planner{}

func (Planner) Validate(runtime.ResolvedPlacement, runtime.CapabilitySet) runtime.Diagnostics {
	return runtime.Diagnostics{{Code: string(errcode.RUN001), Field: "runtime"}}
}

func (Planner) Plan(runtime.ResolvedPlacement, runtime.Observation) (runtime.RuntimePlan, error) {
	return runtime.RuntimePlan{}, errcode.RUN001
}

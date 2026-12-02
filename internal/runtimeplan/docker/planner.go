// Package docker plans Docker placements without contacting a runtime.
package docker

import (
	"errors"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

type Planner struct{}

var _ runtime.RuntimePlanner = Planner{}

func (Planner) Validate(input runtime.ResolvedPlacement, caps runtime.CapabilitySet) runtime.Diagnostics {
	if _, err := runtime.NewDockerAction(input); err != nil {
		return runtime.Diagnostics{{Code: code(err), Field: "placement"}}
	}
	if caps.Runtime != work.RuntimeDocker {
		return runtime.Diagnostics{{Code: string(errcode.RUN001), Field: "target"}}
	}
	return caps.Diagnostics
}

func (Planner) Plan(input runtime.ResolvedPlacement, observed runtime.Observation) (runtime.RuntimePlan, error) {
	action, err := runtime.NewDockerAction(input)
	if err != nil {
		return runtime.RuntimePlan{}, err
	}
	if observed.Target != (runtime.TargetRef{}) &&
		(observed.Target != input.Target || observed.Resource.ID != input.Resource.ID) {
		return runtime.RuntimePlan{}, errcode.RUN002
	}
	if observed.Resource.Generation > input.Resource.Generation || observed.Resource.Fence > input.Resource.Fence {
		return runtime.RuntimePlan{}, errcode.AGENT003
	}
	return runtime.RuntimePlan{Resource: input.Resource, Target: input.Target, Actions: []work.TypedAction{action}}, nil
}

func code(err error) string {
	var failure errcode.Code
	if errors.As(err, &failure) {
		return string(failure)
	}
	return string(errcode.RUN002)
}

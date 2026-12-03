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
	if _, err := newAction(input); err != nil {
		return runtime.Diagnostics{{Code: code(err), Field: "placement"}}
	}
	if caps.Runtime != work.RuntimeDocker {
		return runtime.Diagnostics{{Code: string(errcode.RUN001), Field: "target"}}
	}
	if input.RestartOrdinal != 0 && !caps.Restart {
		return runtime.Diagnostics{{Code: string(errcode.RUN001), Field: runtime.CapabilityRestart}}
	}
	return caps.Diagnostics
}

func (Planner) Plan(input runtime.ResolvedPlacement, observed runtime.Observation) (runtime.RuntimePlan, error) {
	action, err := newAction(input)
	if err != nil {
		return runtime.RuntimePlan{}, err
	}
	if observed.Target != (runtime.TargetRef{}) &&
		(observed.Target != input.Target || observed.Resource.ID != input.Resource.ID) {
		return runtime.RuntimePlan{}, errcode.RUN002
	}
	if olderThan(input.Resource, observed.Resource) {
		return runtime.RuntimePlan{}, errcode.AGENT003
	}
	return runtime.RuntimePlan{Resource: input.Resource, Target: input.Target, Actions: []work.TypedAction{action}}, nil
}

func olderThan(candidate, observed work.ResourceRef) bool {
	return observed.Generation > candidate.Generation || observed.Fence > candidate.Fence
}

func code(err error) string {
	var failure errcode.Code
	if errors.As(err, &failure) {
		return string(failure)
	}
	return string(errcode.RUN002)
}

func newAction(input runtime.ResolvedPlacement) (runtime.DockerAction, error) {
	if input.Target.Kind != work.RuntimeDocker {
		return runtime.DockerAction{}, errcode.RUN001
	}
	if input.Docker != nil && input.Docker.Operation == runtime.DockerEnsure && !runtime.ValidDockerVolumes(input) {
		return runtime.DockerAction{}, errcode.REQ006
	}
	return runtime.NewDockerAction(input)
}

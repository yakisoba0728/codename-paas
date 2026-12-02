// Package swarm reports the alpha capability without connecting to a Swarm manager.
package swarm

import (
	"context"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

type Executor struct{}

var _ runtime.RuntimeExecutor = Executor{}

func (Executor) Capabilities(_ context.Context, target runtime.TargetRef) (runtime.CapabilitySet, error) {
	if target.Kind != work.RuntimeSwarm {
		return runtime.CapabilitySet{}, errcode.RUN002
	}
	return runtime.CapabilitySet{
		Runtime:     work.RuntimeSwarm,
		Unsupported: true,
		Diagnostics: runtime.Diagnostics{{Code: string(errcode.RUN001), Field: "runtime"}},
	}, nil
}

func (Executor) Observe(context.Context, runtime.TargetRef, runtime.ResourceRef) (runtime.Observation, error) {
	return runtime.Observation{}, errcode.RUN001
}

func (Executor) Apply(context.Context, runtime.VerifiedEnvelope) (runtime.Receipt, error) {
	return runtime.Receipt{Outcome: runtime.OutcomeRejected, Code: string(errcode.RUN001)}, errcode.RUN001
}

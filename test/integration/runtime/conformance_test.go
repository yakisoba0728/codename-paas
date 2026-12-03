package runtimeconformance

import (
	"context"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/agent/bootstrap"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

func TestIR3D01(t *testing.T) {
	t.Run("docker-ports-double", func(t *testing.T) {
		f := newFixture(work.RuntimeDocker)
		f.WantCapabilities.Version = "29.10.1"
		f.WantActions = []work.ActionKind{work.ActionEnsureRevision}
		f.RequireReady = true
		f.Planner = plannerDouble{actions: f.WantActions}
		f.Executor = executorDouble(f.Placement, f.WantCapabilities)
		Run(t, f)
	})

	t.Run("kubernetes-ports-double", func(t *testing.T) {
		f := newFixture(work.RuntimeKubernetes)
		f.WantCapabilities = runtime.CapabilitySet{
			Runtime: work.RuntimeKubernetes, Version: "v1.37.2",
			RoutingProfile: "gateway", Controller: "example.test/gateway", Class: "public",
			APIs: []string{"gateway.networking.k8s.io/v1"},
		}
		f.WantActions = []work.ActionKind{work.ActionEnsureRevision, work.ActionApplyRoute}
		f.RequireReady = true
		f.Planner = plannerDouble{actions: f.WantActions}
		f.Executor = executorDouble(f.Placement, f.WantCapabilities)
		Run(t, f)
	})

	t.Run("swarm", func(t *testing.T) {
		f := newFixture(work.RuntimeSwarm)
		components, err := bootstrap.AssembleRuntime(work.RoleClusterConnector, work.RuntimeSwarm, bootstrap.RuntimeFactories{})
		if err != nil {
			t.Fatal(err)
		}
		f.Planner, f.Executor = components.Planner, components.Executor
		f.WantCapabilities.Unsupported = true
		f.WantCapabilities.Diagnostics = runtime.Diagnostics{{Code: string(errcode.RUN001), Field: "runtime"}}
		Run(t, f)
	})
}

func TestSwarmApplyIgnoresAllWork(t *testing.T) {
	f := newFixture(work.RuntimeSwarm)
	components, err := bootstrap.AssembleRuntime(work.RoleClusterConnector, work.RuntimeSwarm, bootstrap.RuntimeFactories{})
	if err != nil {
		t.Fatal(err)
	}
	f.Executor = components.Executor

	receipt, err := f.Executor.Apply(t.Context(), runtime.VerifiedEnvelope{})
	checkRejected(t, receipt, err, errcode.RUN001)
	for kind := work.ActionEnsureRevision; kind <= work.ActionRetireTunnelConnector; kind++ {
		action := &effectAction{probeAction: probeAction{kind: kind, resource: f.Placement.Resource}}
		envelope := f.envelope(t, f.Placement.Target, action, work.StepNumber(kind))
		receipt, err := f.Executor.Apply(t.Context(), envelope)
		checkRejected(t, receipt, err, errcode.RUN001)
		if action.calls != 0 || receipt.Resource != (work.ResourceRef{}) {
			t.Fatalf("Swarm Apply touched action %v: calls=%d receipt=%+v", kind, action.calls, receipt)
		}
	}

	_, err = f.Executor.Capabilities(t.Context(), runtime.TargetRef{Kind: work.RuntimeDocker})
	checkCode(t, err, errcode.RUN001)
}

func newFixture(kind work.RuntimeKind) Fixture {
	target := work.TargetRef{Kind: kind, TargetID: work.ID{1}, AgentID: work.ID{2}}
	return Fixture{
		Placement: runtime.ResolvedPlacement{
			Target:        target,
			Resource:      work.ResourceRef{ID: work.ID{3}, Generation: 1, Fence: 1},
			ApplicationID: work.ID{4}, RevisionID: work.ID{5}, ImageDigest: work.Digest{1},
		},
		WorkKey: runtime.WorkKey{
			InstallationID: work.ID{6}, OrganizationID: work.ID{7},
			OperationID: work.ID{8}, TargetID: target.TargetID,
		},
		WantCapabilities: runtime.CapabilitySet{Runtime: kind},
		Timeout:          time.Second,
	}
}

type plannerDouble struct {
	actions []work.ActionKind
}

func (plannerDouble) Validate(runtime.ResolvedPlacement, runtime.CapabilitySet) runtime.Diagnostics {
	return nil
}

func (d plannerDouble) Plan(in runtime.ResolvedPlacement, _ runtime.Observation) (runtime.RuntimePlan, error) {
	plan := runtime.RuntimePlan{Target: in.Target, Resource: in.Resource}
	for _, kind := range d.actions {
		plan.Actions = append(plan.Actions, probeAction{kind: kind, resource: in.Resource})
	}
	return plan, nil
}

func executorDouble(in runtime.ResolvedPlacement, caps runtime.CapabilitySet) runtime.RuntimeExecutorStub {
	var present bool
	return runtime.RuntimeExecutorStub{
		GetCapabilities: func(_ context.Context, target work.TargetRef) (runtime.CapabilitySet, error) {
			if target.Kind != in.Target.Kind {
				return runtime.CapabilitySet{}, errcode.RUN001
			}
			if target != in.Target {
				return runtime.CapabilitySet{}, errcode.RES001
			}
			return caps, nil
		},
		GetObservation: func(_ context.Context, target work.TargetRef, ref work.ResourceRef) (runtime.Observation, error) {
			if target.Kind != in.Target.Kind {
				return runtime.Observation{}, errcode.RUN001
			}
			if target != in.Target {
				return runtime.Observation{}, errcode.RES001
			}
			observation := runtime.Observation{Resource: work.ResourceRef{ID: ref.ID}, Target: target, ObservedAt: time.Now()}
			if present {
				observation.Resource = in.Resource
				if target.Kind == work.RuntimeDocker {
					observation.Resource.Fence = 0
				}
				observation.RevisionID = in.RevisionID
				observation.Ready = true
			}
			return observation, nil
		},
		ApplyWork: func(_ context.Context, envelope runtime.VerifiedEnvelope) (runtime.Receipt, error) {
			if envelope.Target().Kind != in.Target.Kind || envelope.Action().Kind() == work.ActionRetireRevision {
				return runtime.Receipt{Outcome: runtime.OutcomeRejected, Code: string(errcode.RUN001)}, errcode.RUN001
			}
			if envelope.Target() != in.Target {
				return runtime.Receipt{Outcome: runtime.OutcomeRejected, Code: string(errcode.AGENT003)}, errcode.AGENT003
			}
			present = true
			return runtime.Receipt{Outcome: runtime.OutcomeObserved, Resource: envelope.Action().Resource(), ObservedAt: time.Now()}, nil
		},
	}
}

type effectAction struct {
	probeAction
	calls int
}

func (a *effectAction) Kind() work.ActionKind {
	a.calls++
	return a.probeAction.Kind()
}

func (a *effectAction) Resource() work.ResourceRef {
	a.calls++
	return a.probeAction.Resource()
}

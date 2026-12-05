// Package runtimeconformance runs IR3-D-01 against planner and executor pairs.
package runtimeconformance

import (
	"context"
	"encoding/binary"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

// Fixture describes a fresh target/resource pair. WantCapabilities comes from the
// test environment's configuration, independent of the executor's reply.
type Fixture struct {
	Planner          runtime.RuntimePlanner
	Executor         runtime.RuntimeExecutor
	Placement        runtime.ResolvedPlacement
	WorkKey          runtime.WorkKey
	WantCapabilities runtime.CapabilitySet
	WantActions      []work.ActionKind
	// Routes are route resource actions applied after the placement plan. A K
	// Gateway route is its own resource; deployment plans never carry it.
	Routes       []work.TypedAction
	RequireReady bool
	Timeout      time.Duration
}

func Run(t *testing.T, f Fixture) {
	t.Helper()
	target := f.Placement.Target
	if f.Planner == nil || f.Executor == nil || f.Timeout <= 0 || f.Placement.Resource.ID == (work.ID{}) ||
		target.Kind != f.WantCapabilities.Runtime || f.WorkKey.TargetID != target.TargetID {
		t.Fatal("invalid runtime conformance fixture")
	}

	var declared runtime.CapabilitySet
	if !t.Run("capabilities", func(t *testing.T) {
		declared = f.checkCapabilities(t)
	}) {
		return
	}
	if declared.Unsupported {
		t.Run("unsupported", func(t *testing.T) { f.checkUnsupported(t, declared) })
		return
	}
	if f.Placement.RevisionID == (work.ID{}) || declared.Version == "" {
		t.Fatal("supported runtime conformance requires a revision and version")
	}
	t.Run("plan-apply-observe", func(t *testing.T) { f.checkSupported(t, declared) })
}

func (f Fixture) checkCapabilities(t *testing.T) runtime.CapabilitySet {
	ctx, cancel := context.WithTimeout(t.Context(), f.Timeout)
	defer cancel()
	caps, err := f.Executor.Capabilities(ctx, f.Placement.Target)
	// Node inventory is live scheduling data. The shared contract checks runtime capabilities.
	comparable := caps
	comparable.KubernetesNodeLabels = nil
	if err != nil || !reflect.DeepEqual(comparable, f.WantCapabilities) {
		t.Fatalf("capabilities = %+v, %v; want %+v", caps, err, f.WantCapabilities)
	}
	return caps
}

func (f Fixture) checkUnsupported(t *testing.T, declared runtime.CapabilitySet) {
	ctx, cancel := context.WithTimeout(t.Context(), f.Timeout)
	defer cancel()
	before := f.observeUnsupported(t, ctx)
	diagnostics := f.Planner.Validate(f.Placement, declared)
	if !slices.ContainsFunc(diagnostics, func(d runtime.Diagnostic) bool {
		return d.Code == string(errcode.RUN001) && d.Field != ""
	}) {
		t.Fatalf("unsupported placement diagnostics = %+v; want %v", diagnostics, errcode.RUN001)
	}
	plan, err := f.Planner.Plan(f.Placement, before)
	checkCode(t, err, errcode.RUN001)
	if len(plan.Actions) != 0 {
		t.Fatalf("unsupported placement planned %d actions; want zero", len(plan.Actions))
	}

	action := probeAction{kind: work.ActionEnsureRevision, resource: f.Placement.Resource}
	receipt, err := f.Executor.Apply(ctx, f.envelope(t, f.Placement.Target, action, 1))
	checkRejected(t, receipt, err, errcode.RUN001)
	after := f.observeUnsupported(t, ctx)
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("unsupported Apply changed observation from %+v to %+v", before, after)
	}
}

func (f Fixture) observeUnsupported(t *testing.T, ctx context.Context) runtime.Observation {
	t.Helper()
	observation, err := f.Executor.Observe(ctx, f.Placement.Target, f.Placement.Resource)
	checkCode(t, err, errcode.RUN001)
	if observation.Ready || observation.RevisionID != (work.ID{}) {
		t.Fatalf("unsupported target reported an observed revision: %+v", observation)
	}
	return observation
}

func (f Fixture) checkSupported(t *testing.T, declared runtime.CapabilitySet) {
	ctx, cancel := context.WithTimeout(t.Context(), f.Timeout)
	defer cancel()
	before := f.observeAbsent(t, ctx)
	actions := f.plan(t, declared, before)
	f.observeAbsent(t, ctx)
	if !t.Run("wrong-target", func(t *testing.T) {
		f.checkWrongTarget(t, actions[0])
	}) {
		return
	}
	if !t.Run("wrong-runtime", func(t *testing.T) {
		f.checkWrongRuntime(t, actions[0])
	}) {
		return
	}
	f.observeAbsent(t, ctx)

	step := work.StepNumber(2)
	for _, action := range append(actions, f.Routes...) {
		receipt, err := f.Executor.Apply(ctx, f.envelope(t, f.Placement.Target, action, step))
		if err != nil || receipt.Outcome != runtime.OutcomeObserved ||
			receipt.Resource != action.Resource() || receipt.ObservedAt.IsZero() {
			t.Fatalf("Apply step %d = %+v, %v; want observed receipt for %v", step, receipt, err, action.Resource())
		}
		step++
	}
	f.waitObserved(t, ctx)
}

func (f Fixture) observeAbsent(t *testing.T, ctx context.Context) runtime.Observation {
	t.Helper()
	observed, err := f.Executor.Observe(ctx, f.Placement.Target, f.Placement.Resource)
	if err != nil || observed.Target != f.Placement.Target || observed.Resource.ID != f.Placement.Resource.ID ||
		observed.ObservedAt.IsZero() || observed.Ready || observed.RevisionID != (work.ID{}) {
		t.Fatalf("fresh resource observation = %+v, %v; want an observed, absent revision", observed, err)
	}
	return observed
}

func (f Fixture) plan(t *testing.T, declared runtime.CapabilitySet, before runtime.Observation) []work.TypedAction {
	t.Helper()
	diagnostics := f.Planner.Validate(f.Placement, declared)
	if len(diagnostics) != 0 {
		t.Fatalf("supported placement diagnostics = %+v", diagnostics)
	}
	plan, err := f.Planner.Plan(f.Placement, before)
	if err != nil || plan.Target != f.Placement.Target || plan.Resource != f.Placement.Resource ||
		len(f.WantActions) == 0 || len(plan.Actions) != len(f.WantActions) {
		t.Fatalf("plan = %+v, %v; want actions %v for the placement", plan, err, f.WantActions)
	}
	for i, action := range plan.Actions {
		if action == nil || action.Kind() != f.WantActions[i] || action.Resource() != plan.Resource {
			t.Fatalf("plan action %d = %+v; want kind %v for %v", i, action, f.WantActions[i], plan.Resource)
		}
	}
	return plan.Actions
}

func (f Fixture) checkWrongTarget(t *testing.T, action work.TypedAction) {
	ctx, cancel := context.WithTimeout(t.Context(), f.Timeout)
	defer cancel()
	target := f.Placement.Target
	target.AgentID[0] ^= 1
	if target.AgentID == (work.ID{}) {
		target.AgentID[0] = 2
	}

	_, err := f.Executor.Capabilities(ctx, target)
	checkCode(t, err, errcode.RES001)
	_, err = f.Executor.Observe(ctx, target, f.Placement.Resource)
	checkCode(t, err, errcode.RES001)
	receipt, err := f.Executor.Apply(ctx, f.envelope(t, target, action, 1))
	checkRejected(t, receipt, err, errcode.AGENT003)
}

func (f Fixture) checkWrongRuntime(t *testing.T, action work.TypedAction) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), f.Timeout)
	defer cancel()
	target := f.Placement.Target
	target.Kind = work.RuntimeDocker
	if f.Placement.Target.Kind == work.RuntimeDocker {
		target.Kind = work.RuntimeKubernetes
	}
	_, err := f.Executor.Capabilities(ctx, target)
	checkCode(t, err, errcode.RUN001)
	_, err = f.Executor.Observe(ctx, target, f.Placement.Resource)
	checkCode(t, err, errcode.RUN001)
	receipt, err := f.Executor.Apply(ctx, f.envelope(t, target, action, 1))
	checkRejected(t, receipt, err, errcode.RUN001)
	foreign := f.retirementFor(t, target)
	receipt, err = f.Executor.Apply(ctx, f.envelope(t, f.Placement.Target, foreign, 1))
	checkRejected(t, receipt, err, errcode.RUN001)
}

func (f Fixture) retirementFor(t *testing.T, target work.TargetRef) work.TypedAction {
	t.Helper()
	if target.Kind == work.RuntimeKubernetes {
		action, err := runtime.NewKubernetesRetirement(runtime.KubernetesRetirementSpec{
			Ref: f.Placement.Resource, RevisionID: f.Placement.RevisionID,
		})
		if err != nil {
			t.Fatal(err)
		}
		return action
	}
	action, err := runtime.NewDockerAction(runtime.ResolvedPlacement{
		Target: target, Resource: f.Placement.Resource, RevisionID: f.Placement.RevisionID,
		ApplicationID: f.Placement.Resource.ID,
		Docker: &runtime.DockerPlacement{
			Operation: runtime.DockerRetire, InstallationID: f.WorkKey.InstallationID,
			OrganizationID: f.WorkKey.OrganizationID, EnvironmentID: f.Placement.Resource.ID,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return action
}

func (f Fixture) waitObserved(t *testing.T, ctx context.Context) {
	t.Helper()
	recheck := time.NewTicker(100 * time.Millisecond)
	defer recheck.Stop()
	for {
		observed, err := f.Executor.Observe(ctx, f.Placement.Target, f.Placement.Resource)
		if err != nil {
			t.Fatalf("Observe after Apply: %v", err)
		}
		expected := f.Placement.Resource
		if f.Placement.Target.Kind == work.RuntimeDocker {
			expected.Fence = 0
		}
		if observed.Target == f.Placement.Target && observed.Resource == expected &&
			observed.RevisionID == f.Placement.RevisionID && !observed.ObservedAt.IsZero() &&
			(!f.RequireReady || observed.Ready) {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("resource did not converge: %+v (%v)", observed, ctx.Err())
		case <-recheck.C:
		}
	}
}

func (f Fixture) envelope(t *testing.T, target runtime.TargetRef, action work.TypedAction, step work.StepNumber) runtime.VerifiedEnvelope {
	t.Helper()
	key := f.WorkKey
	key.Step = step
	var digest work.Digest
	binary.BigEndian.PutUint32(digest[:], uint32(key.Step))
	envelope, err := runtime.BindVerifiedEnvelope(key, target, action, digest)
	if err != nil {
		t.Fatalf("bind conformance work: %v", err)
	}
	return envelope
}

func checkRejected(t *testing.T, receipt runtime.Receipt, err error, want errcode.Code) {
	t.Helper()
	checkCode(t, err, want)
	if receipt.Outcome != runtime.OutcomeRejected || receipt.Code != string(want) || !receipt.ObservedAt.IsZero() {
		t.Fatalf("rejection receipt = %+v; want rejected %v with no observed effect", receipt, want)
	}
}

func checkCode(t *testing.T, err error, want errcode.Code) {
	t.Helper()
	if err == nil || errcode.Of(err) != want {
		t.Fatalf("error = %v; want %v", err, want)
	}
}

type probeAction struct {
	kind     work.ActionKind
	resource work.ResourceRef
}

func (a probeAction) Kind() work.ActionKind      { return a.kind }
func (a probeAction) Resource() work.ResourceRef { return a.resource }

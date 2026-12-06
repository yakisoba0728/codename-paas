package bootstrap

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/worker/rollout"
	"github.com/codename-dev/codename/internal/domain/releases"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

func (d productReleaseDispatch) shift(ctx context.Context, app rollout.Application, cmd releases.Command, key ports.StepKey,
	step postgres.DockerStep) error {
	return d.shiftWithWork(ctx, app, cmd, key, key, step)
}

func (d productReleaseDispatch) submitChangedHeldShift(ctx context.Context, principal ports.Principal,
	notice ports.DispatchNotice, effect postgres.ChangedHeldShift) error {
	scope, err := model.NewTenantScope(principal, work.ScopeEnvironment, effect.Scope)
	if err != nil {
		return err
	}
	app := rollout.Application{Scope: scope, ID: effect.Application}
	child := effect.Parent
	child.OperationID, child.HolderID = notice.OperationID, d.holder
	step, err := d.store.DockerStepSource(ctx, child)
	if err != nil {
		return err
	}
	if !approvedCandidate(app, effect.Command, step) || step.Stage != postgres.StageShift {
		return errcode.WORK001
	}
	return d.shiftWithWork(ctx, app, effect.Command, effect.Parent, child, step)
}

func (d productReleaseDispatch) shiftWithWork(ctx context.Context, app rollout.Application, cmd releases.Command,
	parent, key ports.StepKey, step postgres.DockerStep) error {
	shifts, err := d.store.DockerRouteShiftsForStep(ctx, key, cmd.PlacementID)
	if err != nil && !errors.Is(err, errcode.RUN002) {
		return err
	}
	if err != nil || uint64(len(shifts)) != uint64(step.Routes) || cmd.RouteShiftIndex >= step.Routes {
		return d.settleShiftFailure(ctx, app, cmd, parent, key)
	}
	shift := shifts[cmd.RouteShiftIndex]
	scope := app.Scope.Ref()
	uplink, ready, preparedAt, err := d.ready(ctx, scope.InstallationID, parent, step)
	if err != nil {
		return err
	}
	if !ready {
		if time.Since(preparedAt) > step.Limits.MinReady+readinessDeadline {
			return d.settleShiftFailure(ctx, app, cmd, parent, key)
		}
		return stagePending(2 * time.Second)
	}
	raw, input, refused, err := d.shiftRouteInput(ctx, key, step, shift, uplink)
	if err != nil {
		return err
	}
	if refused {
		return d.settleShiftFailure(ctx, app, cmd, parent, key)
	}
	return d.issueShift(ctx, app, cmd, parent, key, shift, raw, input)
}

// shiftRouteInput builds the route work for the slot's ready uplink. refused
// reports route work the approved route set cannot carry.
func (d productReleaseDispatch) shiftRouteInput(ctx context.Context, key ports.StepKey, step postgres.DockerStep,
	shift postgres.DockerRouteShift, uplink netip.AddrPort) ([]byte, agentwire.SignerInput, bool, error) {
	backend := runtime.RouteWorkBackend{Server: step.Server, Address: uplink}
	bound, err := d.store.EdgeRouteBinding(ctx, key, shift)
	if err != nil {
		return nil, agentwire.SignerInput{}, false, err
	}
	if bound {
		backend.Revision, backend.Placement, backend.Target = step.Revision, step.Placement, step.Target
	}
	expected, err := d.store.AdoptedRouteDigest(ctx, key, shift)
	if err != nil {
		return nil, agentwire.SignerInput{}, false, err
	}
	if expected != (work.Digest{}) && !bound {
		return nil, agentwire.SignerInput{}, false, errcode.RUN002
	}
	var carried postgres.CarriedRoute
	if step.Replicas > 1 {
		if carried, err = d.store.CarriedDockerRoute(ctx, key, step, shift); err != nil {
			return nil, agentwire.SignerInput{}, false, err
		}
	}
	backends, err := routeShiftBackends(step.Replicas, step.Placement, backend, carried)
	if err != nil {
		return nil, agentwire.SignerInput{}, true, nil
	}
	raw, input, err := dockerRouteInput(shift, backends, expected)
	if err != nil {
		return nil, agentwire.SignerInput{}, true, nil
	}
	return raw, input, false, nil
}

// issueShift leases, binds and signs the slot's route work.
func (d productReleaseDispatch) issueShift(ctx context.Context, app rollout.Application, cmd releases.Command,
	parent, key ports.StepKey, shift postgres.DockerRouteShift, raw []byte, input agentwire.SignerInput) error {
	scope := app.Scope.Ref()
	key.Step = shift.Step
	envelope, err := agentwire.PrepareSignerEnvelope(agentwire.SignerEnvelope{
		WorkAuthorization: agentwire.WorkAuthorization{
			WorkAttempt: agentwire.WorkAttempt{
				OperationID: work.ID(key.OperationID), AgentID: shift.Agent, TargetID: shift.Target, Step: key.Step,
				ResourceGeneration: work.Generation(shift.Generation),
			},
			InputDigest: input.Digest,
		},
		InstallationID: scope.InstallationID, OrganizationID: scope.OrganizationID, ProjectID: scope.ProjectID,
		EnvironmentID: scope.EnvironmentID, ResourceID: shift.ID, Role: work.RoleEdge, Scope: work.ScopeEnvironment, Input: input,
	})
	if err != nil {
		return err
	}
	fence, err := d.store.PrepareDockerShift(ctx, key, shift, func(postgres.DockerStep) ([]byte, work.Digest, error) {
		return raw, envelope.WorkDigest, nil
	})
	if errors.Is(err, postgres.ErrLeaseBusy) {
		fence, err = d.store.LiveDockerStep(ctx, key)
	}
	if err != nil {
		return err
	}
	if fence.WorkDigest != envelope.WorkDigest {
		return errcode.WORK001
	}
	var receiptOperation work.ID
	if key.OperationID != parent.OperationID {
		receiptOperation = work.ID(key.OperationID)
	}
	if err := d.store.BindRolloutReceipt(ctx, app.Scope, app.ID, cmd, releases.ReceiptBinding{
		Operation: receiptOperation, Target: shift.Target, Agent: shift.Agent, Step: key.Step, ResourceID: shift.ID,
		Generation: work.Generation(shift.Generation), RestartOrdinal: cmd.Ordinal, Digest: envelope.WorkDigest,
	}); err != nil {
		return err
	}
	_, err = d.signer.SignApprovedStep(ctx, ports.ApprovedStepRef{Key: key, Fence: fence})
	return err
}

func (d productReleaseDispatch) settleShiftFailure(ctx context.Context, app rollout.Application, cmd releases.Command,
	parent, key ports.StepKey) error {
	if parent.OperationID != key.OperationID {
		return errcode.RUN002
	}
	return d.settle(ctx, app, cmd, parent, shiftFailure(cmd))
}

func dockerRouteInput(shift postgres.DockerRouteShift, backends []runtime.RouteWorkBackend, expected work.Digest) ([]byte, agentwire.SignerInput, error) {
	if len(backends) == 0 {
		return nil, agentwire.SignerInput{}, errcode.ROUTE002
	}
	for _, backend := range backends {
		if backend.Server == (work.ID{}) || !validate.PrivateBackendIP(backend.Address.Addr()) || backend.Address.Port() == 0 {
			return nil, agentwire.SignerInput{}, errcode.ROUTE002
		}
	}
	raw, err := agentwire.EncodeRouteWork(runtime.RouteWorkInput{
		Route: shift.ID, Group: shift.Group, Host: shift.Host, Profile: shift.Profile, ExpectedTransition: expected,
		Backends: backends,
	})
	if err != nil {
		return nil, agentwire.SignerInput{}, err
	}
	input, err := agentwire.DecodeSignerInput(raw)
	return raw, input, err
}

func shiftFailure(cmd releases.Command) releases.Effect {
	if cmd.RouteShiftIndex != 0 {
		return releases.Unknown
	}
	return releases.Failed
}

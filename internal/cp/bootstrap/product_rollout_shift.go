package bootstrap

import (
	"context"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/worker/rollout"
	"github.com/codename-dev/codename/internal/domain/releases"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

func (d productReleaseDispatch) shift(ctx context.Context, app rollout.Application, cmd releases.Command, key ports.StepKey,
	step postgres.DockerStep) error {
	shifts, err := d.store.DockerRouteShiftsForStep(ctx, key, cmd.PlacementID)
	if err != nil && !errors.Is(err, errcode.RUN002) {
		return err
	}
	if err != nil || uint64(len(shifts)) != uint64(step.Routes) || cmd.RouteShiftIndex >= step.Routes {
		return d.settle(ctx, app, cmd, key, shiftFailure(cmd))
	}
	shift := shifts[cmd.RouteShiftIndex]
	scope := app.Scope.Ref()
	uplink, ready, preparedAt, err := d.ready(ctx, scope.InstallationID, key, step)
	if err != nil {
		return err
	}
	if !ready {
		if time.Since(preparedAt) > step.Limits.MinReady+readinessDeadline {
			return d.settle(ctx, app, cmd, key, shiftFailure(cmd))
		}
		return stagePending(2 * time.Second)
	}
	backend := runtime.RouteWorkBackend{Server: step.Server, Address: uplink}
	bound, err := d.store.EdgeRouteBinding(ctx, key, shift)
	if err != nil {
		return err
	}
	if bound {
		backend.Revision, backend.Placement, backend.Target = step.Revision, step.Placement, step.Target
	}
	expected, err := d.store.AdoptedRouteDigest(ctx, key, shift)
	if err != nil {
		return err
	}
	if expected != (work.Digest{}) && !bound {
		return errcode.RUN002
	}
	raw, input, err := dockerRouteInput(shift, backend, expected)
	if err != nil {
		return d.settle(ctx, app, cmd, key, shiftFailure(cmd))
	}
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
	if fence.Attempt != 1 || fence.WorkDigest != envelope.WorkDigest {
		return errcode.WORK001
	}
	if err := d.store.BindRolloutReceipt(ctx, app.Scope, app.ID, cmd, releases.ReceiptBinding{
		Target: shift.Target, Agent: shift.Agent, Step: key.Step, ResourceID: shift.ID,
		Generation: work.Generation(shift.Generation), RestartOrdinal: cmd.Ordinal, Digest: envelope.WorkDigest,
	}); err != nil {
		return err
	}
	_, err = d.signer.SignApprovedStep(ctx, ports.ApprovedStepRef{Key: key, Fence: fence})
	return err
}

func dockerRouteInput(shift postgres.DockerRouteShift, backend runtime.RouteWorkBackend, expected work.Digest) ([]byte, agentwire.SignerInput, error) {
	if backend.Server == (work.ID{}) || !validate.PrivateBackendIP(backend.Address.Addr()) || backend.Address.Port() == 0 {
		return nil, agentwire.SignerInput{}, errcode.ROUTE002
	}
	raw, err := agentwire.EncodeRouteWork(runtime.RouteWorkInput{
		Route: shift.ID, Group: shift.Group, Host: shift.Host, Profile: shift.Profile, ExpectedTransition: expected,
		Backends: []runtime.RouteWorkBackend{backend},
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

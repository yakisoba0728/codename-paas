package bootstrap

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/cp/worker/rollout"
	"github.com/codename-dev/codename/internal/domain/releases"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

type productReleaseDispatch struct {
	keys   func() *secrets.StorageKeyring
	store  *postgres.Store
	issuer DeploymentIssuer
	signer cpipc.StepSigner
	holder work.ID
}

func productReleaseHandlers(store *postgres.Store, signer cpipc.StepSigner, principal ports.Principal, config WorkerConfig,
	keys func() *secrets.StorageKeyring) (
	func(context.Context, rollout.Worker, ports.DispatchNotice) (bool, error), rollout.Dispatch,
) {
	dispatch := productReleaseDispatch{store: store, issuer: NewDeploymentIssuer(store, signer, config.Installation), signer: signer, holder: ports.ID(config.Principal), keys: keys}
	return func(ctx context.Context, worker rollout.Worker, notice ports.DispatchNotice) (bool, error) {
		if handled, err := dispatch.dispatchHeld(ctx, principal, notice); handled || err != nil {
			return handled, err
		}
		ref, appID, err := store.ProductRolloutApplication(ctx, notice)
		if err != nil || appID == (work.ID{}) {
			return false, err
		}
		scope, err := model.NewTenantScope(principal, work.ScopeEnvironment, ref)
		if err != nil {
			return true, err
		}
		app := rollout.Application{Scope: scope, ID: appID}
		if err := store.CheckProductRolloutStart(ctx, scope, appID, notice); err != nil {
			return true, err
		}
		op := model.OperationID(notice.OperationID)
		if err := store.EnsureDockerRolloutReservations(ctx, scope, appID, op); err != nil {
			if errors.Is(err, errcode.RUN002) {
				return true, store.RejectUnplacedDockerRollout(ctx, scope, op)
			}
			return true, err
		}
		if err := worker.Start(ctx, app, op); err != nil {
			return true, err
		}
		_, err = worker.Advance(context.WithValue(ctx, releaseDispatchNotice{}, notice), app, op)
		return true, err
	}, dispatch
}

func (d productReleaseDispatch) dispatchHeld(ctx context.Context, principal ports.Principal, notice ports.DispatchNotice) (bool, error) {
	held, err := d.store.ChangedHeldShift(ctx, principal, notice)
	if err != nil {
		return true, err
	}
	if held.Application != (work.ID{}) {
		return true, d.submitChangedHeldShift(ctx, principal, notice, held)
	}
	return d.store.DispatchHeldResolution(ctx, principal, notice)
}

type releaseDispatchNotice struct{}

// stagePending puts the notice back until the stage can settle.
type stagePending time.Duration

func (stagePending) Error() string { return "the rollout stage is waiting on its evidence" }

func (p stagePending) RetryAfter() time.Duration { return time.Duration(p) }

var stagePhases = [...]releases.Phase{
	postgres.StagePrepare: releases.Prepare, postgres.StageVerify: releases.Verify,
	postgres.StageShift: releases.Shift, postgres.StageDrain: releases.Drain,
}

// Submit runs the stage the notice names. The notice of step n drives the command of
// sequence n+1. A Docker target takes four steps in order.
func (d productReleaseDispatch) Submit(ctx context.Context, app rollout.Application, cmd releases.Command) error {
	notice, ok := ctx.Value(releaseDispatchNotice{}).(ports.DispatchNotice)
	token, scope := cmd.Token, app.Scope.Ref()
	if !ok || notice.OrganizationID != scope.OrganizationID || work.ID(notice.OperationID) != token.OperationID ||
		(token.Target.Kind != work.RuntimeDocker && token.Target.Kind != work.RuntimeKubernetes) {
		return errcode.WORK001
	}
	// Apply publishes step 1 and source intake publishes step 2. Once the release
	// is attached, either notice can open the rollout's first work step.
	if token.Sequence == 1 && token.Phase == releases.Prepare && notice.Step <= 2 {
		notice.Step = 0
	}
	if notice.Step >= token.Sequence {
		return errcode.WORK001
	}
	if notice.Step+1 != token.Sequence {
		// The stage this notice names has settled.
		return nil
	}
	if token.Phase == releases.Shift {
		if err := d.store.CheckProductRolloutShift(ctx, app.Scope, app.ID, notice, cmd); err != nil {
			return err
		}
	}
	if token.Target.Kind == work.RuntimeKubernetes {
		return d.submitKubernetes(ctx, app, cmd, notice)
	}
	return d.submitDocker(ctx, app, cmd, notice)
}

func (d productReleaseDispatch) submitDocker(ctx context.Context, app rollout.Application, cmd releases.Command, notice ports.DispatchNotice) error {
	token := cmd.Token
	key := ports.StepKey{OrganizationID: notice.OrganizationID, OperationID: notice.OperationID, Step: notice.Step,
		TrustGeneration: notice.TrustGeneration, HolderID: d.holder}
	if token.Phase == releases.Drain && cmd.Retiring.ID != (work.ID{}) {
		if handled, err := d.store.SettleRevokedRetirement(ctx, app.Scope, app.ID, key, token); handled || err != nil {
			return err
		}
	}
	step, err := d.store.DockerStepSource(ctx, key)
	if err != nil {
		return err
	}
	if !step.Lifecycle || !approvedCandidate(app, cmd, step) || step.Stage >= postgres.RolloutStage(len(stagePhases)) || stagePhases[step.Stage] != token.Phase {
		return errcode.WORK001
	}
	switch step.Stage {
	case postgres.StagePrepare:
		return d.issueRevision(ctx, app, cmd, key, step)
	case postgres.StageVerify:
		return d.verify(ctx, app, cmd, key, step)
	case postgres.StageShift:
		if step.Routes != 0 || step.HasShift || cmd.RouteShiftIndex != 0 {
			return d.shift(ctx, app, cmd, key, step)
		}
		return d.settle(ctx, app, cmd, key, releases.Succeeded)
	case postgres.StageDrain:
		if cmd.Retiring.ID == (work.ID{}) {
			return d.settle(ctx, app, cmd, key, releases.Succeeded)
		}
		if cmd.Discard {
			return d.issueWith(ctx, app, cmd, key, retiringInstance(cmd), d.store.PrepareDockerDiscardStep)
		}
		return d.issue(ctx, app, cmd, key, retiringInstance(cmd))
	default:
		return errcode.WORK001
	}
}

func (d productReleaseDispatch) issueRevision(ctx context.Context, app rollout.Application, cmd releases.Command,
	key ports.StepKey, step postgres.DockerStep) error {
	if cmd.Restart && cmd.Exclusive {
		return errcode.WORK001
	}
	if step.PullVersion != (work.ID{}) {
		return d.issuePrivateRevision(ctx, app, cmd, key, step)
	}
	if step.RuntimeSecrets != "" {
		return d.issueRuntimeSecretRevision(ctx, app, cmd, key, key, step)
	}
	return d.issue(ctx, app, cmd, key, retiredInstance{})
}

func approvedCandidate(app rollout.Application, cmd releases.Command, step postgres.DockerStep) bool {
	token, scope := cmd.Token, app.Scope.Ref()
	return step.Application == app.ID && step.Project == scope.ProjectID && step.Environment == scope.EnvironmentID &&
		step.Target == token.Target.TargetID && step.Agent == token.Target.AgentID && step.Assignment == token.Resource.ID &&
		step.Revision == cmd.Desired.ID && step.ImageDigest == cmd.Desired.Digest &&
		step.Placement == cmd.PlacementID && step.RestartOrdinal == cmd.Ordinal
}

func (d productReleaseDispatch) issue(ctx context.Context, app rollout.Application, cmd releases.Command, key ports.StepKey,
	retired retiredInstance) error {
	return d.issueWith(ctx, app, cmd, key, retired, d.store.PrepareDockerStep)
}

func (d productReleaseDispatch) issueWith(ctx context.Context, app rollout.Application, cmd releases.Command, key ports.StepKey,
	retired retiredInstance, prepare func(context.Context, ports.StepKey, func(postgres.DockerStep) ([]byte, work.Digest, error)) (ports.LeaseFence, error)) error {
	scope := app.Scope.Ref()
	var binding releases.ReceiptBinding
	fence, err := prepare(ctx, key, func(step postgres.DockerStep) ([]byte, work.Digest, error) {
		if !approvedCandidate(app, cmd, step) {
			return nil, work.Digest{}, errcode.WORK001
		}
		raw, digest, err := prepareDockerInput(scope.InstallationID, key, step, retired)
		binding = releases.ReceiptBinding{Step: key.Step, Digest: digest, ResourceID: step.Resource, RestartOrdinal: cmd.Ordinal, Generation: work.Generation(step.Generation)}
		return raw, digest, err
	})
	if errors.Is(err, postgres.ErrLeaseBusy) {
		fence, err = d.store.LiveDockerStep(ctx, key)
	}
	if err != nil {
		return err
	}
	if binding.Digest != fence.WorkDigest {
		return errcode.WORK001
	}
	if err := d.store.BindRolloutReceipt(ctx, app.Scope, app.ID, cmd, binding); err != nil {
		return err
	}
	return d.issuer.IssueDeploymentStep(ctx, ApprovedDeploymentStep{
		Reference: ports.ApprovedStepRef{Key: key, Fence: fence}, Scope: scope, Retired: retired,
	})
}

// verify settles the stage once signed reports show the candidate ready for the whole approved window.
func (d productReleaseDispatch) verify(ctx context.Context, app rollout.Application, cmd releases.Command, key ports.StepKey,
	step postgres.DockerStep) error {
	_, ready, preparedAt, err := d.ready(ctx, app.Scope.Ref().InstallationID, key, step)
	if err != nil {
		return err
	}
	if ready {
		return d.settle(ctx, app, cmd, key, releases.Succeeded)
	}
	if deadline := preparedAt.Add(step.Limits.MinReady + readinessDeadline); time.Now().After(deadline) {
		unhealthy, err := d.candidateUnhealthy(ctx, app.Scope.Ref().InstallationID, key, step, deadline)
		if err != nil {
			return err
		}
		if unhealthy {
			return d.store.SettleRolloutFailure(ctx, app.Scope, app.ID, key, cmd.RouteShiftIndex,
				releases.Result{Token: cmd.Token, Effect: releases.Failed, ObservedAt: time.Now().UTC()}, model.FailureUserHealth)
		}
		return d.settle(ctx, app, cmd, key, releases.Failed)
	}
	return stagePending(2 * time.Second)
}

// candidateUnhealthy reads every report of the candidate within its readiness
// window and reports whether its node signed one showing it unready.
func (d productReleaseDispatch) candidateUnhealthy(ctx context.Context, installation work.ID, key ports.StepKey,
	source postgres.DockerStep, deadline time.Time) (bool, error) {
	prepared, candidate, err := d.preparedCandidate(ctx, installation, key, source)
	if err != nil {
		return false, err
	}
	evidence, err := d.store.CandidateWindowReports(ctx, prepared, source.Target, source.Agent, deadline)
	if err != nil {
		return false, err
	}
	return candidateUnhealthy(evidence.Reports, evidence.NodeKey, candidate), nil
}

func (d productReleaseDispatch) ready(ctx context.Context, installation work.ID, key ports.StepKey,
	source postgres.DockerStep) (netip.AddrPort, bool, time.Time, error) {
	prepared, candidate, err := d.preparedCandidate(ctx, installation, key, source)
	if err != nil {
		return netip.AddrPort{}, false, time.Time{}, err
	}
	evidence, err := d.store.CandidateReadiness(ctx, prepared, source.Target, source.Agent)
	if err != nil {
		return netip.AddrPort{}, false, time.Time{}, err
	}
	uplink, ready := sustainedReadiness(evidence.Reports, evidence.NodeKey, candidate, source.Limits.MinReady, time.Now())
	return uplink, ready, evidence.PreparedAt, nil
}

// preparedCandidate names the Prepare step that started the candidate and the
// instance its reports must be bound to.
func (d productReleaseDispatch) preparedCandidate(ctx context.Context, installation work.ID, key ports.StepKey,
	source postgres.DockerStep) (ports.StepKey, readyCandidate, error) {
	prepared := key
	prepareStep := source.LogicalStep - work.StepNumber(source.Stage)
	if source.PullVersion == (work.ID{}) {
		prepared.Step = prepareStep
	} else {
		step, err := d.store.CompletedImagePullStep(ctx, key, source.Target, source.Agent, postgres.DockerPreparedSteps(prepareStep, source.PullVersion))
		if err != nil {
			return prepared, readyCandidate{}, err
		}
		prepared.Step = step
	}
	source.Stage = postgres.StagePrepare
	_, digest, err := prepareDockerInput(installation, prepared, source, retiredInstance{})
	if err != nil {
		return prepared, readyCandidate{}, err
	}
	return prepared, readyCandidate{
		Operation: work.ID(key.OperationID), Agent: source.Agent, Resource: source.Resource, Revision: source.Revision,
		Prepared: prepared.Step, WorkDigest: digest, ImageDigest: source.ImageDigest,
		Generation: work.Generation(source.Generation), RestartOrdinal: source.RestartOrdinal,
	}, nil
}

func (d productReleaseDispatch) settle(ctx context.Context, app rollout.Application, cmd releases.Command, key ports.StepKey,
	effect releases.Effect) error {
	return d.store.SettleRollout(ctx, app.Scope, app.ID, key, cmd.RouteShiftIndex, releases.Result{Token: cmd.Token, Effect: effect, ObservedAt: time.Now().UTC()})
}

// retiringInstance names the instance a Drain command retires. A discard
// retires this run's own failed candidate, so it carries the candidate's
// restart ordinal. A normal drain retires the instance that served before.
func retiringInstance(cmd releases.Command) retiredInstance {
	if cmd.Discard {
		return retiredInstance{Revision: cmd.Retiring.ID, Ordinal: cmd.Ordinal}
	}
	return retiredInstance{Revision: cmd.Retiring.ID, Ordinal: cmd.PreviousOrdinal}
}

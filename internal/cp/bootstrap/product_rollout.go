package bootstrap

import (
	"context"
	"errors"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/worker/rollout"
	"github.com/codename-dev/codename/internal/domain/releases"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

type productReleaseDispatch struct {
	store  *postgres.Store
	issuer DeploymentIssuer
	holder work.ID
}

func productReleaseHandlers(store *postgres.Store, signer cpipc.StepSigner, principal ports.Principal, config WorkerConfig) (
	func(context.Context, rollout.Worker, ports.DispatchNotice) (bool, error), rollout.Dispatch,
) {
	dispatch := productReleaseDispatch{store: store, issuer: NewDeploymentIssuer(store, signer, config.Installation), holder: ports.ID(config.Principal)}
	return func(ctx context.Context, worker rollout.Worker, notice ports.DispatchNotice) (bool, error) {
		ref, appID, err := store.ProductRolloutApplication(ctx, notice)
		if err != nil || appID == (work.ID{}) {
			return false, err
		}
		scope, err := model.NewTenantScope(principal, work.ScopeEnvironment, ref)
		if err != nil {
			return true, err
		}
		app := rollout.Application{Scope: scope, ID: appID}
		op := model.OperationID(notice.OperationID)
		if err := worker.Start(ctx, app, op); err != nil {
			return true, err
		}
		_, err = worker.Advance(context.WithValue(ctx, releaseDispatchNotice{}, notice), app, op)
		return true, err
	}, dispatch
}

type releaseDispatchNotice struct{}

func (d productReleaseDispatch) Submit(ctx context.Context, app rollout.Application, cmd releases.Command) error {
	notice, ok := ctx.Value(releaseDispatchNotice{}).(ports.DispatchNotice)
	token, scope := cmd.Token, app.Scope.Ref()
	// The product issuer currently supports initial Docker preparation.
	if !ok || notice.Step != 0 || notice.OrganizationID != scope.OrganizationID || work.ID(notice.OperationID) != token.OperationID ||
		token.Sequence != 1 || token.Phase != releases.Prepare || token.Target.Kind != work.RuntimeDocker ||
		cmd.Restart || cmd.Previous.ID != (work.ID{}) {
		return errcode.WORK001
	}
	key := ports.StepKey{OrganizationID: notice.OrganizationID, OperationID: notice.OperationID, Step: 0,
		TrustGeneration: notice.TrustGeneration, HolderID: d.holder}
	fence, err := d.store.PrepareDockerStep(ctx, key, func(step postgres.DockerStep) ([]byte, work.Digest, error) {
		if step.Application != app.ID || step.Project != scope.ProjectID || step.Environment != scope.EnvironmentID ||
			step.Target != token.Target.TargetID || step.Agent != token.Target.AgentID || step.Assignment != token.Resource.ID ||
			step.Revision != cmd.Desired.ID || step.ImageDigest != cmd.Desired.Digest ||
			step.Placement != cmd.PlacementID {
			return nil, work.Digest{}, errcode.WORK001
		}
		return prepareDockerInput(scope.InstallationID, key, step)
	})
	if errors.Is(err, postgres.ErrLeaseBusy) {
		fence, err = d.store.LiveDockerStep(ctx, key)
	}
	if err != nil {
		return err
	}
	return d.issuer.IssueDeploymentStep(ctx, ApprovedDeploymentStep{
		Reference: ports.ApprovedStepRef{Key: key, Fence: fence}, Scope: scope,
	})
}

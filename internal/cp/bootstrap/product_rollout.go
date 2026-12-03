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
	signer cpipc.StepSigner
	holder work.ID
}

func productReleaseHandlers(store *postgres.Store, signer cpipc.StepSigner, principal ports.Principal, config WorkerConfig) (
	func(context.Context, rollout.Worker, ports.DispatchNotice) (bool, error), rollout.Dispatch,
) {
	dispatch := productReleaseDispatch{store: store, issuer: NewDeploymentIssuer(store, signer, config.Installation), signer: signer, holder: ports.ID(config.Principal)}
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
	if !ok || notice.OrganizationID != scope.OrganizationID || work.ID(notice.OperationID) != token.OperationID {
		return errcode.WORK001
	}
	if token.Target.Kind == work.RuntimeKubernetes {
		return d.submitKubernetes(ctx, app, cmd, notice)
	}
	if token.Phase == releases.Verify && token.Sequence == 2 && notice.Step == 1 && token.Target.Kind == work.RuntimeDocker {
		// Verification waits for a signed workload observation.
		return nil
	}
	if notice.Step != 0 || token.Sequence != 1 || token.Phase != releases.Prepare || token.Target.Kind != work.RuntimeDocker ||
		(cmd.Restart && cmd.Exclusive) || (!cmd.Restart && cmd.Previous.ID != (work.ID{})) {
		return errcode.WORK001
	}
	key := ports.StepKey{OrganizationID: notice.OrganizationID, OperationID: notice.OperationID, Step: 0,
		TrustGeneration: notice.TrustGeneration, HolderID: d.holder}
	var binding releases.ReceiptBinding
	fence, err := d.store.PrepareDockerStep(ctx, key, func(step postgres.DockerStep) ([]byte, work.Digest, error) {
		if step.Application != app.ID || step.Project != scope.ProjectID || step.Environment != scope.EnvironmentID ||
			step.Target != token.Target.TargetID || step.Agent != token.Target.AgentID || step.Assignment != token.Resource.ID ||
			step.Revision != cmd.Desired.ID || step.ImageDigest != cmd.Desired.Digest ||
			step.Placement != cmd.PlacementID || step.RestartOrdinal != cmd.Ordinal {
			return nil, work.Digest{}, errcode.WORK001
		}
		raw, digest, err := prepareDockerInput(scope.InstallationID, key, step)
		binding = releases.ReceiptBinding{Step: key.Step, Digest: digest, ResourceID: step.Resource, RestartOrdinal: step.RestartOrdinal, Generation: work.Generation(step.Generation)}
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
	if err := d.store.BindRolloutReceipt(ctx, app.Scope, app.ID, token, binding); err != nil {
		return err
	}
	return d.issuer.IssueDeploymentStep(ctx, ApprovedDeploymentStep{
		Reference: ports.ApprovedStepRef{Key: key, Fence: fence}, Scope: scope,
	})
}

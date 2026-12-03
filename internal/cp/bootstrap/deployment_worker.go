package bootstrap

import (
	"context"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

type DeploymentEffect struct {
	Scope         model.ScopeRef
	Stage         deploy.Stage
	Retry         bool
	Digest        work.Digest
	Target, Agent work.ID
	Evaluate      postgres.DeploymentStepEvaluation
}

type DeploymentResolver func(context.Context, ports.DispatchNotice) (*DeploymentEffect, error)

type ApprovedDeploymentStep struct {
	Reference ports.ApprovedStepRef
	Scope     model.ScopeRef
	Stage     deploy.Stage
	Retired   retiredInstance
}

// DeploymentIssuer hands an approved, leased step to the runtime issuance path.
// The issuer persists the intent and obtains an independent signature before delivery.
type DeploymentIssuer interface {
	IssueDeploymentStep(context.Context, ApprovedDeploymentStep) error
}

func DeploymentDispatch(store *postgres.Store, principal ports.Principal, resolve DeploymentResolver,
	issuer DeploymentIssuer, next ports.DispatchHandler) ports.DispatchHandler {
	return func(ctx context.Context, notice ports.DispatchNotice) error {
		if store == nil || resolve == nil || issuer == nil {
			return errcode.REQ006
		}
		handled, err := store.DispatchHeldResolution(ctx, principal, notice)
		if err != nil || handled {
			return err
		}
		effect, err := resolve(ctx, notice)
		if err != nil {
			return err
		}
		if effect == nil {
			if next == nil {
				return errcode.RUN001
			}
			return next(ctx, notice)
		}
		return issueDeployment(ctx, store, principal, notice, effect, issuer)
	}
}

func issueDeployment(ctx context.Context, store *postgres.Store, principal ports.Principal, notice ports.DispatchNotice,
	effect *DeploymentEffect, issuer DeploymentIssuer) error {
	if notice.OrganizationID != effect.Scope.OrganizationID || effect.Evaluate == nil {
		return errcode.REQ006
	}
	scope, err := model.NewTenantScope(principal, work.ScopeEnvironment, effect.Scope)
	if err != nil {
		return err
	}
	key := ports.StepKey{OrganizationID: notice.OrganizationID, OperationID: notice.OperationID, Step: notice.Step,
		HolderID: work.ID(principal.ID()), TrustGeneration: notice.TrustGeneration}
	if err := store.EnsureStep(ctx, key, effect.Digest, effect.Target, effect.Agent); err != nil {
		return err
	}
	fence, err := store.Acquire(ctx, key)
	if err != nil {
		return err
	}
	if effect.Retry {
		if err := store.ApproveDeploymentRetry(ctx, scope, fence, effect.Stage, effect.Evaluate); err != nil {
			return err
		}
	} else {
		allowed, err := store.CheckDeploymentEffect(ctx, scope, fence, effect.Stage, effect.Evaluate)
		if err != nil || !allowed {
			return err
		}
	}
	bounded, cancel := context.WithDeadline(ctx, fence.ExpiresAt)
	defer cancel()
	return runCancellableDeployment(bounded, func(poll context.Context) error {
		return store.CheckRunningOperation(poll, key)
	}, func(run context.Context) error {
		return issuer.IssueDeploymentStep(run, ApprovedDeploymentStep{
			Reference: ports.ApprovedStepRef{Key: key, Fence: fence}, Scope: effect.Scope, Stage: effect.Stage,
		})
	})
}

type productDeploymentIssuer struct {
	store        *postgres.Store
	signer       cpipc.StepSigner
	installation work.ID
}

// NewDeploymentIssuer uses the product worker's lease and the independent signer.
// Delivery and receipt verification are driven by the signed envelope and inbox.
func NewDeploymentIssuer(store *postgres.Store, signer cpipc.StepSigner, installation work.ID) DeploymentIssuer {
	return productDeploymentIssuer{store, signer, installation}
}

func (i productDeploymentIssuer) IssueDeploymentStep(ctx context.Context, step ApprovedDeploymentStep) error {
	ref := step.Reference
	if i.store == nil || i.signer == nil || step.Scope.InstallationID != i.installation {
		return errcode.REQ006
	}
	if err := i.store.ProposeDockerStep(ctx, ref, step.Scope, func(source postgres.DockerStep) ([]byte, work.Digest, error) {
		return prepareDockerInput(i.installation, ref.Key, source, step.Retired)
	}); err != nil {
		return err
	}
	_, err := i.signer.SignApprovedStep(ctx, ref)
	return err
}

func runCancellableDeployment(ctx context.Context, check func(context.Context) error, run func(context.Context) error) error {
	if err := check(ctx); err != nil {
		return err
	}
	effect, stop := context.WithCancel(ctx)
	defer stop()
	polling := make(chan error, 1)
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-effect.Done():
				polling <- nil
				return
			case <-ticker.C:
				bounded, cancel := context.WithTimeout(effect, 2*time.Second)
				err := check(bounded)
				cancel()
				if err != nil {
					if effect.Err() != nil {
						err = nil
					}
					stop()
					polling <- err
					return
				}
			}
		}
	}()
	err := run(effect)
	stop()
	if cause := <-polling; cause != nil {
		if errors.Is(err, context.Canceled) || err == nil {
			return cause
		}
		return errors.Join(err, cause)
	}
	return err
}

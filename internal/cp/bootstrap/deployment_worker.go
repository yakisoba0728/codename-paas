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
	Execute       func(context.Context, ports.ApprovedStepRef) error
}

type DeploymentResolver func(context.Context, ports.DispatchNotice, cpipc.StepSigner) (*DeploymentEffect, error)

func DeploymentDispatch(store *postgres.Store, principal ports.Principal, signer cpipc.StepSigner,
	resolve DeploymentResolver, next ports.DispatchHandler) ports.DispatchHandler {
	return func(ctx context.Context, notice ports.DispatchNotice) error {
		effect, err := resolve(ctx, notice, signer)
		if err != nil {
			return err
		}
		if effect == nil {
			return next(ctx, notice)
		}
		return executeDeployment(ctx, store, principal, notice, effect)
	}
}

func executeDeployment(ctx context.Context, store *postgres.Store, principal ports.Principal, notice ports.DispatchNotice, effect *DeploymentEffect) error {
	if notice.OrganizationID != effect.Scope.OrganizationID || effect.Execute == nil || effect.Evaluate == nil {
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
		return effect.Execute(run, ports.ApprovedStepRef{Key: key, Fence: fence})
	})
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

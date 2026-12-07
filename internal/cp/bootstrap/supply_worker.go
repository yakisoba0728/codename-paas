package bootstrap

import (
	"context"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/queue"
	"github.com/codename-dev/codename/internal/cp/worker/supply"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

func supplyDispatch(store *postgres.Store, principal ports.Principal, effects supply.Effects, intake supply.Intake, next ports.DispatchHandler) ports.DispatchHandler {
	effects.RejectConflict = store.RejectConflictingSupply
	if build := effects.Build; build != nil {
		effects.Build = func(ctx context.Context, job ports.SupplyJob) (work.ID, error) {
			var evidence work.ID
			err := store.WithBuildPoolSlot(ctx, job, func() error {
				var err error
				evidence, err = build(ctx, job)
				return err
			})
			return evidence, err
		}
	}
	dispatch := effects.Dispatch(intake, next)
	return func(ctx context.Context, notice ports.DispatchNotice) error {
		if notice.Step != 1 || next == nil {
			return dispatch(ctx, notice)
		}
		approved, err := store.HasSupplyApproval(ctx, notice, principal)
		if err != nil {
			return err
		}
		if !approved {
			return next(ctx, notice)
		}
		return dispatch(ctx, notice)
	}
}

func workerSupplyConfig(config WorkerConfig, deps WorkerDependencies, store *postgres.Store) (queue.RiverConfig, error) {
	river := queue.RiverConfig{RecordExecutorWait: deps.ReleaseRouteWait.afterExecutorWait(store.RecordExecutorWait), IncludeProviders: deps.ProviderAccounts != nil || deps.Tunnels != nil || deps.Tailnet != nil}
	river.ClassifyFailure = dispatchFailure
	if err := configureGitHubSupply(&river, store, config.GitHubIntake, deps.GitHub, deps.GitHubPolling); err != nil {
		return river, err
	}
	var err error
	river.CollectRegistryImages, err = configureRegistryCollection(store, deps.RegistryGCAccount, deps.RegistryGC, deps.RegistryDeleter)
	return river, err
}

func workerDispatch(config WorkerConfig, deps WorkerDependencies, store *postgres.Store, principal ports.Principal,
	signer cpipc.StepSigner) (ports.DispatchHandler, *TailnetWorker, error) {
	dispatch, err := providerDispatch(config, deps, store, deps.Dispatch(store, signer))
	if err != nil {
		return nil, nil, err
	}
	dispatch, err = workerRuntimeDispatch(config, deps, store, principal, signer, dispatch)
	if err != nil {
		return nil, nil, err
	}
	if deps.ProviderAccounts != nil {
		accounts := *deps.ProviderAccounts
		accounts.Store, accounts.Installation, accounts.Holder, accounts.Next = store, config.Installation, ports.ID(config.Principal), dispatch
		dispatch = accounts.Handle
	}
	if deps.Tunnels != nil {
		tunnels, err := configuredTunnelWorker(config, store, *deps.Tunnels, dispatch)
		if err != nil {
			return nil, nil, err
		}
		dispatch = tunnels.Handle
	}
	var tailnet *TailnetWorker
	if deps.Tailnet != nil {
		value, err := configuredTailnetWorker(config, store, *deps.Tailnet, dispatch)
		if err != nil {
			return nil, nil, err
		}
		tailnet, dispatch = &value, value.Handle
	}
	dispatch = specRouteDispatch(specRouteSource(store), deps.SpecRoutes, deps.ReleaseRouteWait, dispatch)
	return cancelledDenial(store.CheckRunningOperation, dispatch), tailnet, nil
}

func workerRuntimeDispatch(config WorkerConfig, deps WorkerDependencies, store *postgres.Store,
	principal ports.Principal, signer cpipc.StepSigner, dispatch ports.DispatchHandler) (ports.DispatchHandler, error) {
	if deps.Deployments != nil {
		issuer := deps.DeploymentIssuer
		if issuer == nil {
			issuer = NewDeploymentIssuer(store, signer, config.Installation)
		}
		dispatch = DeploymentDispatch(store, principal, deps.Deployments, issuer, dispatch)
	}
	if deps.Supply != nil {
		intake, err := cpipc.NewSupplyClient(config.GitHubIntake)
		if err != nil {
			return nil, err
		}
		dispatch = supplyDispatch(store, principal, *deps.Supply, intake, dispatch)
	}
	if deps.ReleaseWork != nil {
		releaseWorker, err := RegisterReleaseWorker(store, deps.ReleaseDispatch)
		if err != nil {
			return nil, err
		}
		next := dispatch
		dispatch = func(ctx context.Context, notice ports.DispatchNotice) error {
			handled, err := deps.ReleaseWork(ctx, releaseWorker, notice)
			if handled || err != nil {
				return err
			}
			return next(ctx, notice)
		}
	}
	if deps.EdgeRoutes != nil {
		edgeSigner := deps.edgeSigner
		if edgeSigner == nil {
			edgeSigner = signer
		}
		linked := deps.RouteNetwork.withDefaults()
		if linked.Paths == nil && linked.Connector != nil {
			linked.Paths = signedRoutePaths{store: store, signer: edgeSigner, publish: deps.EdgeRoutes, connector: linked.Connector}
		}
		network := routeNetworkDispatch{store: store, installation: config.Installation, runtime: linked, finalize: deps.FinalizeRoute}
		dispatch = edgeDispatch(store, work.ID(config.Principal), edgeSigner, deps.EdgeRoutes, deps.FinalizeRoute, network, dispatch)
	}
	return dispatch, nil
}

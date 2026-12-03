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

func supplyDispatch(store *postgres.Store, effects supply.Effects, intake supply.Intake, next ports.DispatchHandler) ports.DispatchHandler {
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
	return effects.Dispatch(intake, next)
}

func workerSupplyConfig(config WorkerConfig, deps WorkerDependencies, store *postgres.Store) (queue.RiverConfig, error) {
	river := queue.RiverConfig{}
	if err := configureGitHubSupply(&river, store, config.GitHubIntake, deps.GitHub, deps.GitHubPolling); err != nil {
		return river, err
	}
	var err error
	river.CollectRegistryImages, err = configureRegistryCollection(store, deps.RegistryGCAccount, deps.RegistryGC, deps.RegistryDeleter)
	return river, err
}

func workerDispatch(config WorkerConfig, deps WorkerDependencies, store *postgres.Store, principal ports.Principal,
	signer cpipc.StepSigner) (ports.DispatchHandler, error) {
	dispatch, err := providerDispatch(config, deps, store, deps.Dispatch(store, signer))
	if err != nil {
		return nil, err
	}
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
		dispatch = supplyDispatch(store, *deps.Supply, intake, dispatch)
	}
	if deps.EdgeRoutes != nil {
		linked := deps.RouteNetwork.withDefaults()
		if linked.Paths == nil && linked.Connector != nil {
			linked.Paths = signedRoutePaths{store: store, signer: signer, publish: deps.EdgeRoutes, connector: linked.Connector}
		}
		network := routeNetworkDispatch{store: store, installation: config.Installation, runtime: linked, finalize: deps.FinalizeRoute}
		dispatch = edgeDispatch(store, work.ID(config.Principal), signer, deps.EdgeRoutes, deps.FinalizeRoute, network, dispatch)
	}
	return dispatch, nil
}

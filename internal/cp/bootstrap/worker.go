package bootstrap

import (
	"context"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/queue"
	"github.com/codename-dev/codename/internal/adapters/registry"
	"github.com/codename-dev/codename/internal/cp/worker"
	"github.com/codename-dev/codename/internal/cp/worker/providers"
	"github.com/codename-dev/codename/internal/cp/worker/rollout"
	"github.com/codename-dev/codename/internal/cp/worker/supply"
	"github.com/codename-dev/codename/internal/domain/operations"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
	"github.com/codename-dev/codename/internal/transport/egress"
)

type WorkerConfig struct {
	DatabaseDSN      string
	Installation     ports.ID
	Principal        ports.SubjectID
	LeaseTTL         time.Duration
	ScanInterval     time.Duration
	Signer           cpipc.Endpoint
	ProviderMaterial *cpipc.Endpoint
	GitHubIntake     cpipc.Endpoint
	LogIntake        *cpipc.Endpoint
	TailnetClaim     *cpipc.Endpoint
}

type WorkerDependencies struct {
	SpecRoutes             ports.SpecRouteExecutor
	ProviderAccounts       *ProviderAccountWorker
	Tunnels                *TunnelWorkerDependencies
	Tailnet                *TailnetWorkerDependencies
	Verifier               operations.ReceiptVerifier
	LogGrants              LogGrantResolver
	Dispatch               func(ports.StepLeases, cpipc.StepSigner) ports.DispatchHandler
	ResolveProvider        func(context.Context, ports.DispatchNotice, ports.ProviderMaterialIntake, ports.ProviderMaterialApproval) (providers.Effect, error)
	GitHub                 *supply.Webhooks
	GitHubPolling          *GitHubPolling
	RegistryGC             *rollout.ImageGC
	RegistryDeleter        *registry.Deleter
	Deployments            DeploymentResolver
	DeploymentIssuer       DeploymentIssuer
	NotificationCredential NotificationCredential
}

func RunWorker(ctx context.Context, config WorkerConfig, deps WorkerDependencies) error {
	if deps.Verifier == nil || deps.Dispatch == nil || config.ScanInterval <= 0 {
		return errors.New("worker requires receipt verification, dispatch and a positive scan interval")
	}
	if (deps.Deployments == nil) != (deps.DeploymentIssuer == nil) {
		return errcode.REQ006
	}
	principal, err := model.NewSubject(config.Principal, model.SubjectSystem)
	if err != nil {
		return err
	}
	signer, err := cpipc.NewSignerClient(config.Signer)
	if err != nil {
		return err
	}
	store, err := postgres.OpenWorker(ctx, config.DatabaseDSN, config.Installation, 8, config.LeaseTTL)
	if err != nil {
		return err
	}
	defer store.Close()
	riverConfig := queue.RiverConfig{IncludeProviders: deps.ProviderAccounts != nil || deps.Tunnels != nil || deps.Tailnet != nil}
	if err := configureGitHubSupply(&riverConfig, store, config.GitHubIntake, deps.GitHub, deps.GitHubPolling); err != nil {
		return err
	}
	riverConfig.CollectRegistryImages = registryCollection(deps.RegistryGC, deps.RegistryDeleter)
	dispatcher, err := queue.NewRiver(store.QueuePool(), store.DispatchBinder, riverConfig)
	if err != nil {
		return err
	}
	handle, tailnet, err := workerDispatch(config, deps, store, signer, principal)
	if err != nil {
		return err
	}
	processor := operations.ReceiptProcessor{Inbox: store, Verifier: deps.Verifier}
	loop := worker.Worker{
		Dispatcher: dispatcher, Outbox: store, Handle: handle, Interval: config.ScanInterval,
		ProcessReceipts: func(ctx context.Context, org ports.ID) error {
			scope, err := model.NewTenantScope(principal, work.ScopeOrganization, model.ScopeRef{
				InstallationID: config.Installation, OrganizationID: org,
			})
			if err != nil {
				return err
			}
			for ctx.Err() == nil {
				processed, err := processor.Process(ctx, scope)
				if err != nil || !processed {
					return err
				}
			}
			return ctx.Err()
		},
	}
	return runWithTailnetClaims(ctx, config.TailnetClaim, tailnet, func(ctx context.Context) error {
		return runWithLogIntake(ctx, config, deps.LogGrants, store, loop.Run)
	})
}

func workerDispatch(config WorkerConfig, deps WorkerDependencies, store *postgres.Store, signer cpipc.StepSigner,
	principal ports.Principal) (ports.DispatchHandler, *TailnetWorker, error) {
	handle, err := providerDispatch(config, deps, store, deps.Dispatch(store, signer))
	if err != nil {
		return nil, nil, err
	}
	if deps.Deployments != nil {
		handle = DeploymentDispatch(store, principal, deps.Deployments, deps.DeploymentIssuer, handle)
	}
	if deps.ProviderAccounts != nil {
		accounts := *deps.ProviderAccounts
		accounts.Store, accounts.Installation, accounts.Holder, accounts.Next = store, config.Installation, ports.ID(config.Principal), handle
		handle = accounts.Handle
	}
	if deps.Tunnels != nil {
		tunnels, err := configuredTunnelWorker(config, store, *deps.Tunnels, handle)
		if err != nil {
			return nil, nil, err
		}
		handle = tunnels.Handle
	}
	handle = (NotificationTests{Store: store, Holder: ports.ID(config.Principal),
		Egress: egress.New(), Credential: deps.NotificationCredential, Next: handle}).Handle
	var tailnet *TailnetWorker
	if deps.Tailnet != nil {
		value, err := configuredTailnetWorker(config, store, *deps.Tailnet, handle)
		if err != nil {
			return nil, nil, err
		}
		tailnet, handle = &value, value.Handle
	}
	handle = specRouteDispatch(specRouteSource(store), deps.SpecRoutes, handle)
	return handle, tailnet, nil
}

func runWithLogIntake(ctx context.Context, config WorkerConfig, grants LogGrantResolver, store *postgres.Store, run func(context.Context) error) error {
	if config.LogIntake == nil {
		if grants != nil {
			return cpipc.ErrConfig
		}
		return run(ctx)
	}
	if grants == nil {
		return cpipc.ErrConfig
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	server, err := cpipc.StartLogIntake(ctx, *config.LogIntake, workerLogHandler(config.Installation, grants, store))
	if err != nil {
		return err
	}
	intake := make(chan error, 1)
	go func() {
		intake <- server.Wait()
		cancel()
	}()
	err = run(ctx)
	cancel()
	return errors.Join(err, <-intake)
}

func providerDispatch(config WorkerConfig, deps WorkerDependencies, store *postgres.Store, next ports.DispatchHandler) (ports.DispatchHandler, error) {
	if deps.ResolveProvider == nil && (config.ProviderMaterial == nil || deps.Tunnels != nil || deps.Tailnet != nil || deps.ProviderAccounts != nil) {
		return next, nil
	}
	if deps.ResolveProvider == nil || config.ProviderMaterial == nil {
		return nil, cpipc.ErrConfig
	}
	intake, err := cpipc.NewMaterialClient(*config.ProviderMaterial)
	if err != nil {
		return nil, err
	}
	approval := func(ctx context.Context, step ports.ApprovedStepRef) (ports.ApprovedProviderMaterial, error) {
		return store.ReadProviderMaterialApproval(ctx, config.Installation, step)
	}
	dispatch := providers.Dispatch{Holder: ports.ID(config.Principal), Leases: store, Next: next,
		Resolve: func(ctx context.Context, notice ports.DispatchNotice) (providers.Effect, error) {
			return deps.ResolveProvider(ctx, notice, intake, approval)
		},
	}
	return dispatch.Handle, nil
}

func configuredTunnelWorker(config WorkerConfig, store *postgres.Store, deps TunnelWorkerDependencies, next ports.DispatchHandler) (TunnelWorker, error) {
	if deps.Materials == nil || deps.Finalizer == nil {
		if config.ProviderMaterial == nil {
			return TunnelWorker{}, cpipc.ErrConfig
		}
		material, err := cpipc.NewMaterialClient(*config.ProviderMaterial)
		if err != nil {
			return TunnelWorker{}, err
		}
		deps.Materials, deps.Finalizer = material, material
	}
	if deps.Egress == nil {
		deps.Egress = egress.New()
	}
	if deps.Keys == nil || deps.Connectors == nil || deps.RotationKey == (ports.WriteOnlyValue{}) {
		return TunnelWorker{}, cpipc.ErrConfig
	}
	return TunnelWorker{Store: store, Holder: ports.ID(config.Principal), Installation: config.Installation,
		Next: next, TunnelWorkerDependencies: deps}, nil
}

func configuredTailnetWorker(config WorkerConfig, store *postgres.Store, deps TailnetWorkerDependencies, next ports.DispatchHandler) (TailnetWorker, error) {
	if deps.Materials == nil {
		if config.ProviderMaterial == nil {
			return TailnetWorker{}, cpipc.ErrConfig
		}
		material, err := cpipc.NewMaterialClient(*config.ProviderMaterial)
		if err != nil {
			return TailnetWorker{}, err
		}
		deps.Materials = material
	}
	if deps.Egress == nil {
		deps.Egress = egress.New()
	}
	if deps.Keys == nil {
		return TailnetWorker{}, cpipc.ErrConfig
	}
	return TailnetWorker{Store: store, Installation: config.Installation, Holder: ports.ID(config.Principal),
		Next: next, TailnetWorkerDependencies: deps}, nil
}

func runWithTailnetClaims(ctx context.Context, endpoint *cpipc.Endpoint, worker *TailnetWorker, run func(context.Context) error) error {
	if endpoint == nil {
		return run(ctx)
	}
	if worker == nil {
		return cpipc.ErrConfig
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	socket, err := cpipc.StartTailnetJoin(ctx, *endpoint, worker.Redeem)
	if err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() {
		done <- socket.Wait()
		cancel()
	}()
	err = run(ctx)
	cancel()
	return errors.Join(err, <-done)
}

func registryCollection(gc *rollout.ImageGC, deleter *registry.Deleter) func(context.Context) error {
	if gc == nil {
		return nil
	}
	collector := *gc
	if deleter != nil {
		collector.Registry = *deleter
	}
	return collector.Run
}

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
	DatabaseDSN       string
	Installation      ports.ID
	Principal         ports.SubjectID
	LeaseTTL          time.Duration
	ScanInterval      time.Duration
	Signer            cpipc.Endpoint
	ProviderMaterial  *cpipc.Endpoint
	RecoveryProviders *RecoveryProviderRuntime
	GitHubIntake      cpipc.Endpoint
	LogIntake         *cpipc.Endpoint
	LogSources        []ports.LogSource
	EdgeRelay         *cpipc.Endpoint
	RouteCompletion   *cpipc.Endpoint
}

type WorkerDependencies struct {
	Verifier               operations.ReceiptVerifier
	LogGrants              LogGrantResolver
	LogSessions            EdgeReportSessions
	LogSigner              cpipc.LogGrantSigner
	MaterialIntake         ports.ProviderMaterialIntake
	Dispatch               func(ports.StepLeases, cpipc.StepSigner) ports.DispatchHandler
	ResolveProvider        func(context.Context, ports.DispatchNotice, ports.ProviderMaterialIntake, ports.ProviderMaterialApproval) (providers.Effect, error)
	GitHub                 *supply.Webhooks
	GitHubPolling          *GitHubPolling
	RegistryGC             *rollout.ImageGC
	RegistryDeleter        *registry.Deleter
	Deployments            DeploymentResolver
	DeploymentIssuer       DeploymentIssuer
	NotificationCredential NotificationCredential
	Signer                 cpipc.StepSigner
	EdgeRoutes             EdgeWorkPublisher
	FinalizeRoute          RouteFinalizer
	RouteNetwork           RouteNetworkRuntime
}

func RunWorker(ctx context.Context, config WorkerConfig, deps WorkerDependencies) error {
	if err := configureRouteWorker(config, &deps); err != nil {
		return err
	}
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
	signer, err := configuredWorkerSigner(config.Signer, deps.Signer)
	if err != nil {
		return err
	}
	store, err := postgres.OpenWorker(ctx, config.DatabaseDSN, config.Installation, 8, config.LeaseTTL)
	if err != nil {
		return err
	}
	defer store.Close()
	riverConfig, err := makeRiverConfig(config, deps, store)
	if err != nil {
		return err
	}
	dispatcher, err := queue.NewRiver(store.QueuePool(), store.DispatchBinder, riverConfig)
	if err != nil {
		return err
	}
	handle, err := makeDispatch(config, deps, store, principal, signer)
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
	return runWithLogIntake(ctx, config, deps, store, loop.Run)
}

func configuredWorkerSigner(endpoint cpipc.Endpoint, signer cpipc.StepSigner) (cpipc.StepSigner, error) {
	if signer == nil {
		return cpipc.NewSignerClient(endpoint)
	}
	if endpoint.Path != "" {
		return nil, cpipc.ErrConfig
	}
	return signer, nil
}

func makeDispatch(config WorkerConfig, deps WorkerDependencies, store *postgres.Store, principal ports.Principal,
	signer cpipc.StepSigner) (ports.DispatchHandler, error) {
	handle, err := providerDispatch(config, deps, store, deps.Dispatch(store, signer))
	if err != nil {
		return nil, err
	}
	if deps.Deployments != nil {
		handle = DeploymentDispatch(store, principal, deps.Deployments, deps.DeploymentIssuer, handle)
	}
	if deps.EdgeRoutes != nil {
		linked := deps.RouteNetwork.withDefaults()
		if linked.Paths == nil && linked.Connector != nil {
			linked.Paths = signedRoutePaths{store: store, signer: signer, publish: deps.EdgeRoutes, connector: linked.Connector}
		}
		network := routeNetworkDispatch{store: store, installation: config.Installation, runtime: linked, finalize: deps.FinalizeRoute}
		handle = edgeDispatch(store, work.ID(config.Principal), signer, deps.EdgeRoutes, deps.FinalizeRoute, network, handle)
	}
	handle = (NotificationTests{Store: store, Holder: ports.ID(config.Principal),
		Egress: egress.New(), Credential: deps.NotificationCredential, Next: handle}).Handle
	return handle, nil
}

func makeRiverConfig(config WorkerConfig, deps WorkerDependencies, store *postgres.Store) (queue.RiverConfig, error) {
	riverConfig := queue.RiverConfig{}
	if err := configureGitHubSupply(&riverConfig, store, config.GitHubIntake, deps.GitHub, deps.GitHubPolling); err != nil {
		return queue.RiverConfig{}, err
	}
	riverConfig.CollectRegistryImages = registryCollection(deps.RegistryGC, deps.RegistryDeleter)
	return riverConfig, nil
}

func configureRouteWorker(config WorkerConfig, deps *WorkerDependencies) error {
	if config.EdgeRelay != nil {
		if err := configureEdgeRelay(*config.EdgeRelay, deps); err != nil {
			return err
		}
	}
	if config.RouteCompletion == nil {
		return nil
	}
	if deps.FinalizeRoute != nil {
		return cpipc.ErrConfig
	}
	finalize, err := cpipc.NewRouteCompletionClient(*config.RouteCompletion)
	deps.FinalizeRoute = finalize
	return err
}

func configureEdgeRelay(endpoint cpipc.Endpoint, deps *WorkerDependencies) error {
	if deps.EdgeRoutes != nil {
		return cpipc.ErrConfig
	}
	publish, err := cpipc.NewEdgeWorkClient(endpoint)
	if err != nil {
		return err
	}
	deps.EdgeRoutes = publish
	if deps.Dispatch == nil {
		deps.Dispatch = func(ports.StepLeases, cpipc.StepSigner) ports.DispatchHandler {
			return func(context.Context, ports.DispatchNotice) error { return errcode.RES001 }
		}
	}
	if deps.Verifier != nil {
		return nil
	}
	resolve, err := cpipc.NewRouteReportSessionClient(endpoint)
	if err != nil {
		return err
	}
	deps.Verifier = EdgeReceiptVerifier{Sessions: func(ctx context.Context, org work.ID, ref ports.AgentSessionRef) (EdgeReportSession, error) {
		result, err := resolve(ctx, ports.RouteReportSessionRequest{Organization: org, Session: ref})
		if errors.Is(err, cpipc.ErrDenied) {
			return EdgeReportSession{}, errcode.AGENT003
		}
		return result, err
	}}
	return nil
}

func runWithLogIntake(ctx context.Context, config WorkerConfig, deps WorkerDependencies, store *postgres.Store, run func(context.Context) error) error {
	if config.LogIntake == nil {
		if deps.LogGrants != nil || len(config.LogSources) > 0 {
			return cpipc.ErrConfig
		}
		return run(ctx)
	}
	var commit cpipc.LogHandler
	var pull cpipc.LogGrantPull
	if len(config.LogSources) > 0 {
		transfer, err := configureLogTransfer(config, deps, store)
		if err != nil {
			return err
		}
		commit, pull, err = WorkerLogHandlers(store, config.Installation, config.LogSources, transfer.sessions, transfer.sign)
		if err != nil {
			return err
		}
	} else if deps.LogGrants != nil {
		commit = workerLogHandler(config.Installation, deps.LogGrants, store)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	server, err := cpipc.StartLogIntakeWithGrants(ctx, *config.LogIntake, commit, pull)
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
	if config.RecoveryProviders != nil {
		deps.ResolveProvider = config.RecoveryProviders.resolve(store, config, deps.ResolveProvider)
	}
	intake := deps.MaterialIntake
	if config.ProviderMaterial != nil {
		if intake != nil {
			return nil, cpipc.ErrConfig
		}
		remote, err := cpipc.NewMaterialClient(*config.ProviderMaterial)
		if err != nil {
			return nil, err
		}
		intake = remote
	}
	if deps.ResolveProvider == nil && intake == nil {
		return next, nil
	}
	if deps.ResolveProvider == nil || intake == nil {
		return nil, cpipc.ErrConfig
	}
	approval := func(ctx context.Context, step ports.ApprovedStepRef) (ports.ApprovedProviderMaterial, error) {
		return store.BeginProviderMaterialAttempt(ctx, config.Installation, step)
	}
	dispatch := providers.Dispatch{Holder: ports.ID(config.Principal), Leases: store, Acquire: store.AcquireProviderStep, Complete: store.CompleteProviderStep, HoldRetry: store.HoldProviderRetry, Next: next,
		Resolve: func(ctx context.Context, notice ports.DispatchNotice) (providers.Effect, error) {
			return deps.ResolveProvider(ctx, notice, intake, approval)
		},
	}
	return dispatch.Handle, nil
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

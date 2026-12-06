package bootstrap

import (
	"context"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/queue"
	"github.com/codename-dev/codename/internal/adapters/registry"
	"github.com/codename-dev/codename/internal/adapters/signing"
	"github.com/codename-dev/codename/internal/cp/worker"
	"github.com/codename-dev/codename/internal/cp/worker/providers"
	"github.com/codename-dev/codename/internal/cp/worker/rollout"
	"github.com/codename-dev/codename/internal/cp/worker/supply"
	"github.com/codename-dev/codename/internal/domain/operations"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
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
	GitHubIntake      cpipc.Endpoint
	WebhookVerifier   *cpipc.Endpoint
	LogIntake         *cpipc.Endpoint
	EdgeRelay         *cpipc.Endpoint
	edgeSigner        *cpipc.Endpoint
	RouteCompletion   *cpipc.Endpoint
	TailnetClaim      *cpipc.Endpoint
	RecoveryProviders *RecoveryProviderRuntime
	LogSources        []ports.LogSource
}

type WorkerDependencies struct {
	ReleaseDispatch        rollout.Dispatch
	ReleaseWork            func(context.Context, rollout.Worker, ports.DispatchNotice) (bool, error)
	SpecRoutes             ports.SpecRouteExecutor
	ProviderAccounts       *ProviderAccountWorker
	Tunnels                *TunnelWorkerDependencies
	Tailnet                *TailnetWorkerDependencies
	Verifier               operations.ReceiptVerifier
	LogGrants              LogGrantResolver
	LogSessions            EdgeReportSessions
	LogSigner              cpipc.LogGrantSigner
	MaterialIntake         ports.ProviderMaterialIntake
	Dispatch               func(ports.StepLeases, cpipc.StepSigner) ports.DispatchHandler
	ResolveProvider        func(context.Context, ports.DispatchNotice, ports.ProviderMaterialIntake, ports.ProviderMaterialApproval) (providers.Effect, error)
	GitHub                 *supply.Webhooks
	GitHubPolling          *GitHubPolling
	Supply                 *supply.Effects
	RegistryGC             *rollout.ImageGC
	RegistryGCAccount      *RegistryGCAccount
	RegistryDeleter        *registry.Deleter
	Deployments            DeploymentResolver
	DeploymentIssuer       DeploymentIssuer
	NotificationCredential NotificationCredential
	Signer                 cpipc.StepSigner
	EdgeRoutes             EdgeWorkPublisher
	edgeSigner             cpipc.StepSigner
	FinalizeRoute          RouteFinalizer
	ReleaseRouteWait       RouteWaitReleaser
	RouteNetwork           RouteNetworkRuntime
	productGitHub          *productGitHubConfig
	productRollouts        bool
	productWorker          *productWorkerServices
}

func RunWorker(ctx context.Context, config WorkerConfig, deps WorkerDependencies) error {
	if err := configureRouteWorker(config, &deps); err != nil {
		return err
	}
	if deps.Dispatch == nil || config.ScanInterval <= 0 {
		return errors.New("worker requires dispatch and a positive scan interval")
	}
	if (deps.ReleaseDispatch == nil) != (deps.ReleaseWork == nil) {
		return errcode.REQ006
	}
	if deps.Deployments == nil && deps.DeploymentIssuer != nil {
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
	if client, ok := signer.(*cpipc.SignerClient); ok && deps.productRollouts {
		store.ConfigureHeldQuarantineChecker(client.HeldIdentityQuarantined)
	}
	keys := &workerSecretKeys{}
	if err := loadWorkerSecretKeys(ctx, store, config.Installation, keys); err != nil {
		return err
	}
	return runWorkerSession(ctx, config, deps, store, keys, principal, signer)
}

func runWorkerSession(ctx context.Context, config WorkerConfig, deps WorkerDependencies, store *postgres.Store,
	keys *workerSecretKeys, principal ports.Principal, signer cpipc.StepSigner) error {
	var connector *signedConnectors
	var err error
	if deps.productWorker != nil {
		connector, err = deps.productWorker.configureProviders(config, &deps, store, keys)
		if err != nil {
			return err
		}
	}
	if deps.productGitHub != nil {
		if err := deps.productGitHub.configure(&config, &deps, store, keys, signer); err != nil {
			return err
		}
	}
	if deps.productWorker != nil && deps.productWorker.oci != nil {
		deps.productWorker.oci.configure(&deps, store, keys, egress.New())
	}
	if deps.productRollouts {
		deps.ReleaseWork, deps.ReleaseDispatch = productReleaseHandlers(store, signer, principal, config, keys.current.Load)
	}
	riverConfig, err := workerSupplyConfig(config, deps, store)
	if err != nil {
		return err
	}
	if deps.productWorker != nil {
		riverConfig.BackupHandler, err = deps.productWorker.backupHandler(config, store, keys)
		if err != nil {
			return err
		}
	}
	dispatcher, err := queue.NewRiver(store.QueuePool(), store.DispatchBinder, riverConfig)
	if err != nil {
		return err
	}
	if deps.productRollouts {
		store.ConfigureRolloutContinuation(dispatcher.Enqueue)
	}
	handle, tailnet, err := workerDispatch(config, deps, store, principal, signer)
	if err != nil {
		return err
	}
	handle = (NotificationTests{Store: store, Holder: ports.ID(config.Principal),
		Egress: egress.New(), Credential: deps.NotificationCredential, Next: handle}).Handle
	processor := operations.ReceiptProcessor{Inbox: store, Verifier: deps.Verifier, Inventory: ProcessRuntimeReportFrame}
	if deps.Verifier == nil {
		processor.VerifyInTx = verifyNodeReceipt
	}
	loop := worker.Worker{
		Dispatcher: dispatcher, Outbox: store, Handle: handle, Interval: config.ScanInterval, Retryable: postgres.RetryableScanError,
		ProcessReceipts: func(ctx context.Context, org ports.ID) error {
			return processWorkerReceipts(ctx, store, processor, principal, model.ScopeRef{
				InstallationID: config.Installation, OrganizationID: org,
			})
		},
	}
	run := loop.Run
	if connector != nil {
		run = func(ctx context.Context) error { return connector.reconcile(ctx, loop.Run) }
	}
	return runWorkerIntakes(ctx, config, deps, store, keys, tailnet, run)
}

func processWorkerReceipts(ctx context.Context, store *postgres.Store, processor operations.ReceiptProcessor,
	principal ports.Principal, ref model.ScopeRef) error {
	scope, err := model.NewTenantScope(principal, work.ScopeOrganization, ref)
	if err != nil {
		return err
	}
	if err := drainReceiptInbox(ctx, processor, scope); err != nil {
		return err
	}
	return store.ReconcileHeldReceipts(ctx, scope)
}

func runWorkerIntakes(ctx context.Context, config WorkerConfig, deps WorkerDependencies, store *postgres.Store,
	keys *workerSecretKeys, tailnet *TailnetWorker, run func(context.Context) error) error {
	return runWithWebhookVerifier(ctx, config.WebhookVerifier, deps.GitHub, func(ctx context.Context) error {
		return runWithTailnetClaims(ctx, config.TailnetClaim, tailnet, func(ctx context.Context) error {
			return runWorkerServices(ctx, config, deps, store, keys, run)
		})
	})
}

func runWorkerServices(ctx context.Context, config WorkerConfig, deps WorkerDependencies, store *postgres.Store,
	keys *workerSecretKeys, run func(context.Context) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	inspection, err := configuredRegistryWorker(ctx, store, config.Installation, keys)
	if err != nil {
		return err
	}
	intakes := []*cpipc.Server{inspection}
	if deps.productWorker != nil {
		var extra []*cpipc.Server
		run, extra, err = deps.productWorker.start(ctx, config, store, keys, run)
		intakes = append(intakes, extra...)
		if err != nil {
			cancel()
			return errors.Join(err, serveAPI(ctx, cancel, func(context.Context) error { return nil }, intakes...))
		}
	}
	return serveAPI(ctx, cancel, func(ctx context.Context) error {
		return runWithLogIntake(ctx, config, deps, store, run)
	}, intakes...)
}

func drainReceiptInbox(ctx context.Context, processor operations.ReceiptProcessor, scope ports.TenantScope) error {
	for ctx.Err() == nil {
		processed, err := processor.Process(ctx, scope)
		if err != nil || !processed {
			return err
		}
	}
	return ctx.Err()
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

func configureRouteWorker(config WorkerConfig, deps *WorkerDependencies) error {
	if config.edgeSigner != nil {
		signer, err := cpipc.NewSignerClient(*config.edgeSigner)
		if err != nil {
			return err
		}
		deps.edgeSigner = signer
	}
	if config.EdgeRelay != nil {
		if err := configureEdgeRelay(*config.EdgeRelay, deps); err != nil {
			return err
		}
	}
	if config.RouteCompletion == nil {
		return nil
	}
	if deps.FinalizeRoute != nil || deps.ReleaseRouteWait != nil {
		return cpipc.ErrConfig
	}
	finalize, err := cpipc.NewRouteCompletionClient(*config.RouteCompletion)
	if err != nil {
		return err
	}
	deps.FinalizeRoute = finalize
	deps.ReleaseRouteWait, err = cpipc.NewRouteWaitReleaseClient(*config.RouteCompletion)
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
	if deps.Verifier != nil || deps.productWorker != nil {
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
	if deps.ResolveProvider == nil && deps.MaterialIntake == nil && (intake == nil || deps.Tunnels != nil || deps.Tailnet != nil || deps.ProviderAccounts != nil) {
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

func verifyNodeReceipt(ctx context.Context, tx ports.TenantTx, org ports.ID, frame []byte) (ports.VerifiedReceipt, error) {
	authorities, ok := tx.(ports.ReceiptAuthorities)
	if !ok {
		return ports.VerifiedReceipt{}, errcode.PLATFORM001
	}
	return (signing.NodeReceipts{Authorities: authorities}).VerifyReceipt(ctx, org, frame)
}

func dockerDispatch(installation, holder work.ID) func(ports.StepLeases, cpipc.StepSigner) ports.DispatchHandler {
	return func(leases ports.StepLeases, signer cpipc.StepSigner) ports.DispatchHandler {
		store, ok := leases.(*postgres.Store)
		return func(ctx context.Context, notice ports.DispatchNotice) error {
			if !ok {
				return errcode.PLATFORM001
			}
			key := ports.StepKey{OrganizationID: notice.OrganizationID, OperationID: notice.OperationID, Step: notice.Step,
				TrustGeneration: notice.TrustGeneration, HolderID: holder}
			fence, err := store.PrepareDockerStep(ctx, key, func(s postgres.DockerStep) ([]byte, work.Digest, error) {
				return prepareDockerInput(installation, key, s, retiredInstance{})
			})
			if errors.Is(err, postgres.ErrLeaseBusy) {
				fence, err = store.LiveDockerStep(ctx, key)
			}
			if err != nil {
				return err
			}
			err = NewDeploymentIssuer(store, signer, installation).IssueDeploymentStep(ctx, ApprovedDeploymentStep{
				Reference: ports.ApprovedStepRef{Key: key, Fence: fence},
				Scope:     model.ScopeRef{InstallationID: installation, OrganizationID: key.OrganizationID},
			})
			if fence.Attempt < 3 && (errors.Is(err, cpipc.ErrDenied) || errors.Is(err, cpipc.ErrUnavailable)) {
				return signingRetry{err}
			}
			return err
		}
	}
}

type signingRetry struct{ error }

func (signingRetry) RetryAfter() time.Duration { return 5 * time.Second }

// retiredInstance names the previous instance a drain stage removes.
type retiredInstance struct {
	Revision work.ID
	Ordinal  uint64
}

func prepareDockerInput(installation work.ID, key ports.StepKey, s postgres.DockerStep, retired retiredInstance) ([]byte, work.Digest, error) {
	var input agentwire.SignerInput
	var raw []byte
	var err error
	switch {
	case s.Stage == postgres.StagePrepare && retired == (retiredInstance{}):
		refs, readErr := s.RuntimeSecrets.Refs()
		if readErr != nil {
			return nil, work.Digest{}, readErr
		}
		input, raw, err = agentwire.PrepareDockerRevision(agentwire.DockerRevisionInput{
			Application: s.Application, Service: s.Service, Revision: s.Revision, Placement: s.Placement,
			Slot: s.Slot, Repository: s.Repository, ImageDigest: s.ImageDigest, PullVersion: s.PullVersion, Port: s.Port, RestartOrdinal: s.RestartOrdinal,
			Secrets: refs,
		})
	case s.Stage == postgres.StageDrain && retired.Revision != (work.ID{}):
		input, raw, err = agentwire.PrepareDockerRetirement(agentwire.DockerRetirementInput{
			Application: s.Application, Service: s.Service, Revision: retired.Revision,
			RestartOrdinal: retired.Ordinal, DrainTimeout: s.Limits.DrainTimeout,
		})
	default:
		err = errcode.WORK001
	}
	if err != nil {
		return nil, work.Digest{}, err
	}
	return dockerInputDigest(installation, key, s, input, raw)
}

func dockerInputDigest(installation work.ID, key ports.StepKey, s postgres.DockerStep, input agentwire.SignerInput,
	raw []byte) ([]byte, work.Digest, error) {
	env, err := agentwire.PrepareSignerEnvelope(agentwire.SignerEnvelope{
		WorkAuthorization: agentwire.WorkAuthorization{
			WorkAttempt: agentwire.WorkAttempt{OperationID: work.ID(key.OperationID), AgentID: s.Agent, TargetID: s.Target,
				Step: key.Step, ResourceGeneration: work.Generation(s.Generation)},
			InputDigest: input.Digest,
		},
		InstallationID: installation, OrganizationID: key.OrganizationID, ProjectID: s.Project, EnvironmentID: s.Environment,
		ResourceID: s.Resource, Role: work.RoleWorkload, Scope: work.ScopeEnvironment, Input: input,
	})
	return raw, env.WorkDigest, err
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
	if deps.Keys == nil && deps.currentKeys == nil {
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
	if deps.Keys == nil && deps.currentKeys == nil {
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

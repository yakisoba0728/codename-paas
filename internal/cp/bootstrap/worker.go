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
	DatabaseDSN      string
	Installation     ports.ID
	Principal        ports.SubjectID
	LeaseTTL         time.Duration
	ScanInterval     time.Duration
	Signer           cpipc.Endpoint
	ProviderMaterial *cpipc.Endpoint
	GitHubIntake     cpipc.Endpoint
	LogIntake        *cpipc.Endpoint
}

type WorkerDependencies struct {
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
	if deps.Dispatch == nil || config.ScanInterval <= 0 {
		return errors.New("worker requires dispatch and a positive scan interval")
	}
	if deps.Deployments == nil && deps.DeploymentIssuer != nil {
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
	riverConfig := queue.RiverConfig{}
	if err := configureGitHubSupply(&riverConfig, store, config.GitHubIntake, deps.GitHub, deps.GitHubPolling); err != nil {
		return err
	}
	riverConfig.CollectRegistryImages = registryCollection(deps.RegistryGC, deps.RegistryDeleter)
	dispatcher, err := queue.NewRiver(store.QueuePool(), store.DispatchBinder, riverConfig)
	if err != nil {
		return err
	}
	handle, err := providerDispatch(config, deps, store, deps.Dispatch(store, signer))
	if err != nil {
		return err
	}
	if deps.Deployments != nil {
		issuer := deps.DeploymentIssuer
		if issuer == nil {
			issuer = NewDeploymentIssuer(store, signer, config.Installation)
		}
		handle = DeploymentDispatch(store, principal, deps.Deployments, issuer, handle)
	}
	handle = (NotificationTests{Store: store, Holder: ports.ID(config.Principal),
		Egress: egress.New(), Credential: deps.NotificationCredential, Next: handle}).Handle
	processor := operations.ReceiptProcessor{Inbox: store, Verifier: deps.Verifier}
	if deps.Verifier == nil {
		processor.VerifyInTx = verifyNodeReceipt
	}
	loop := worker.Worker{
		Dispatcher: dispatcher, Outbox: store, Handle: handle, Interval: config.ScanInterval, Retryable: postgres.RetryableScanError,
		ProcessReceipts: func(ctx context.Context, org ports.ID) error {
			scope, err := model.NewTenantScope(principal, work.ScopeOrganization, model.ScopeRef{
				InstallationID: config.Installation, OrganizationID: org,
			})
			if err != nil {
				return err
			}
			return drainReceiptInbox(ctx, processor, scope)
		},
	}
	return runWorkerServices(ctx, config, deps.LogGrants, store, loop.Run)
}

func runWorkerServices(ctx context.Context, config WorkerConfig, grants LogGrantResolver, store *postgres.Store, run func(context.Context) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	inspection, err := configuredRegistryWorker(ctx, store, config.Installation)
	if err != nil {
		return err
	}
	withLogs := func() error { return runWithLogIntake(ctx, config, grants, store, run) }
	if inspection == nil {
		return withLogs()
	}
	return waitProductPair(cancel, withLogs, inspection.Wait)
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
	if deps.ResolveProvider == nil && config.ProviderMaterial == nil {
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
				return prepareDockerInput(installation, key, s)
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

func prepareDockerInput(installation work.ID, key ports.StepKey, s postgres.DockerStep) ([]byte, work.Digest, error) {
	input, raw, err := agentwire.PrepareDockerRevision(agentwire.DockerRevisionInput{
		Application: s.Application, Service: s.Service, Revision: s.Revision, Placement: s.Placement,
		Slot: s.Slot, Repository: s.Repository, ImageDigest: s.ImageDigest, Port: s.Port,
	})
	if err != nil {
		return nil, work.Digest{}, err
	}
	env, err := agentwire.PrepareSignerEnvelope(agentwire.SignerEnvelope{
		WorkAuthorization: agentwire.WorkAuthorization{
			WorkAttempt: agentwire.WorkAttempt{OperationID: work.ID(key.OperationID), AgentID: s.Agent, TargetID: s.Target,
				Step: key.Step, ResourceGeneration: work.Generation(s.Generation)},
			InputDigest: input.Digest,
		},
		InstallationID: installation, OrganizationID: key.OrganizationID, ProjectID: s.Project, EnvironmentID: s.Environment,
		ResourceID: s.Application, Role: work.RoleWorkload, Scope: work.ScopeEnvironment, Input: input,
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

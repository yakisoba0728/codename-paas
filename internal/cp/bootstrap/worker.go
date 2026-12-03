package bootstrap

import (
	"context"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/queue"
	"github.com/codename-dev/codename/internal/cp/worker"
	"github.com/codename-dev/codename/internal/cp/worker/providers"
	"github.com/codename-dev/codename/internal/cp/worker/supply"
	"github.com/codename-dev/codename/internal/domain/operations"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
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
}

type WorkerDependencies struct {
	Verifier        operations.ReceiptVerifier
	Dispatch        func(ports.StepLeases, cpipc.StepSigner) ports.DispatchHandler
	ResolveProvider func(context.Context, ports.DispatchNotice, ports.ProviderMaterialIntake) (providers.Effect, error)
	GitHub          *supply.Webhooks
}

func RunWorker(ctx context.Context, config WorkerConfig, deps WorkerDependencies) error {
	if deps.Verifier == nil || deps.Dispatch == nil || config.ScanInterval <= 0 {
		return errors.New("worker requires receipt verification, dispatch and a positive scan interval")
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
	var verify postgres.VerifyGitHubDelivery
	if deps.GitHub != nil {
		hooks := *deps.GitHub
		intake, err := cpipc.NewGitHubIntakeClient(config.GitHubIntake)
		if err != nil {
			return err
		}
		hooks.Admit = intake.Admit
		verify = hooks.Verify
		riverConfig.RetainWebhooks = store.RetainGitHubDeliveries
	}
	dispatcher, err := queue.NewRiver(store.QueuePool(), store.DispatchBinder, riverConfig)
	if err != nil {
		return err
	}
	handle, err := providerDispatch(config, deps, store, deps.Dispatch(store, signer))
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
				if err != nil {
					return err
				}
				if !processed {
					return processWebhookBatch(ctx, store, org, verify)
				}
			}
			return ctx.Err()
		},
	}
	return loop.Run(ctx)
}

func providerDispatch(config WorkerConfig, deps WorkerDependencies, leases ports.StepLeases, next ports.DispatchHandler) (ports.DispatchHandler, error) {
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
	dispatch := providers.Dispatch{Holder: ports.ID(config.Principal), Leases: leases, Next: next,
		Resolve: func(ctx context.Context, notice ports.DispatchNotice) (providers.Effect, error) {
			return deps.ResolveProvider(ctx, notice, intake)
		},
	}
	return dispatch.Handle, nil
}

func processWebhookBatch(ctx context.Context, store *postgres.Store, org ports.ID, verify postgres.VerifyGitHubDelivery) error {
	if verify == nil {
		return nil
	}
	for range 8 {
		found, err := store.ProcessGitHubDelivery(ctx, org, verify)
		if err != nil || !found {
			return err
		}
	}
	return nil
}

package bootstrap

import (
	"context"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/queue"
	"github.com/codename-dev/codename/internal/cp/worker"
	"github.com/codename-dev/codename/internal/domain/operations"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

type WorkerConfig struct {
	DatabaseDSN  string
	Installation ports.ID
	Principal    ports.SubjectID
	LeaseTTL     time.Duration
	ScanInterval time.Duration
	Signer       cpipc.Endpoint
}

type WorkerDependencies struct {
	Verifier operations.ReceiptVerifier
	Dispatch func(ports.StepLeases, cpipc.StepSigner) ports.DispatchHandler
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
	dispatcher, err := queue.NewRiver(store.QueuePool(), store.DispatchBinder, queue.RiverConfig{})
	if err != nil {
		return err
	}
	processor := operations.ReceiptProcessor{Inbox: store, Verifier: deps.Verifier}
	loop := worker.Worker{
		Dispatcher: dispatcher, Outbox: store, Handle: deps.Dispatch(store, signer), Interval: config.ScanInterval,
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
	return loop.Run(ctx)
}

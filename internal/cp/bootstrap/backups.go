package bootstrap

import (
	"context"
	"encoding/json"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/ports"
)

func backupPlanRegistry(identity *postgres.IdentityStore, deployments postgres.DeploymentStore) (*postgres.PlanStore, ports.PlanRegistry) {
	var backup postgres.BackupConfiguration
	jobs := postgres.BackupJobPlans{}
	store := postgres.NewPlanStore(identity, func(ctx context.Context, tx ports.TenantTx, action model.Action,
		resource ports.ScopedResource, input json.RawMessage) (postgres.PlanEvaluation, error) {
		if postgres.IsBackupConfiguration(action) {
			return backup.Evaluate(ctx, tx, action, resource, input)
		}
		if postgres.IsBackupJob(action) {
			return jobs.Evaluate(ctx, tx, action, resource, input)
		}
		return deployments.Evaluate(ctx, tx, action, resource, input)
	})
	backup.Plans = store
	return store, backupRegistry{backup: backup, jobs: jobs, fallback: rollbackRegistry{deployments}}
}

type backupRegistry struct {
	backup   postgres.BackupConfiguration
	jobs     postgres.BackupJobPlans
	fallback ports.PlanRegistry
}

func (r backupRegistry) Lookup(action model.Action) (ports.PlanHandler, bool) {
	if postgres.IsBackupConfiguration(action) {
		return r.backup.Apply, true
	}
	if postgres.IsBackupJob(action) {
		return r.jobs.Apply, true
	}
	return r.fallback.Lookup(action)
}

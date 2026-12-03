package bootstrap

import (
	"context"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/worker/rollout"
	"github.com/codename-dev/codename/internal/domain/releases"
	"github.com/codename-dev/codename/internal/model"
)

type releaseApproval struct{ store *postgres.Store }

func (a releaseApproval) Resolve(ctx context.Context, application rollout.Application, op model.OperationID) (releases.Plan, error) {
	return a.store.ApprovedRollout(ctx, application.Scope, application.ID, op)
}

// RegisterReleaseWorker binds the accepted PostgreSQL state to the release worker
// using the deployment issuer's dispatch installed by the product worker.
func RegisterReleaseWorker(store *postgres.Store, dispatch rollout.Dispatch) (rollout.Worker, error) {
	return NewReleaseWorker(store, rollout.Approval(releaseApproval{store: store}), dispatch)
}

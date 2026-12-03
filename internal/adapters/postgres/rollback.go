package postgres

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

const RollbackAction model.Action = "planReleaseRollback"

type rollbackInput struct {
	BaseGeneration work.Generation `json:"baseGeneration"`
	PlacementRef   work.ID         `json:"placementRef"`
	RevisionRef    *work.ID        `json:"revisionRef,omitempty"`
}

func (s DeploymentStore) RollbackBoundary(ctx context.Context, tx ports.TenantTx,
	base plans.Boundary, raw json.RawMessage) (plans.Boundary, error) {
	db, err := deployTx(tx, base.Resource.Scope)
	if err != nil {
		return plans.Boundary{}, err
	}
	var input rollbackInput
	if err := json.Unmarshal(raw, &input); err != nil || input.PlacementRef == (work.ID{}) || input.BaseGeneration == 0 {
		return plans.Boundary{}, errcode.REQ006
	}
	app := base.Resource.Resource.ID
	row, err := db.queries.ResolveRollbackRevision(ctx, sqlgen.ResolveRollbackRevisionParams{
		OrgID: postgresID(base.Resource.Scope.OrganizationID), ApplicationID: postgresID(app), PlacementID: postgresID(input.PlacementRef),
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return plans.Boundary{}, errcode.RES001
	case err != nil:
		return plans.Boundary{}, databaseError("could not resolve rollback revision", err)
	}
	revision := row.LastHealthyRevisionID
	if row.ActiveRevisionID == revision && row.PreviousRevision.Valid {
		revision = row.PreviousRevision
	}
	if input.RevisionRef != nil {
		revision = postgresID(*input.RevisionRef)
		if revision != row.LastHealthyRevisionID && revision != row.PreviousRevision {
			return plans.Boundary{}, errcode.RUN002
		}
	}
	if !revision.Valid {
		return plans.Boundary{}, errcode.RUN002
	}
	snapshot, err := db.resolveRevisionDeployment(ctx, app, revision.Bytes, []work.ID{input.PlacementRef})
	if err != nil {
		return plans.Boundary{}, err
	}
	if snapshot.Generation != base.Resource.Resource.Generation {
		return plans.Boundary{}, errcode.PLAN003
	}
	review, err := deploy.Analyze(snapshot.Base, snapshot.Desired, snapshot.Steps)
	if err != nil {
		return plans.Boundary{}, err
	}
	base.DiffDigest, err = review.Digest()
	base.Policy.Risk, base.Irreversible = review.Risk, review.Irreversible
	base.Changes = []plans.ChangeUnit{{Target: input.PlacementRef, Transition: RollbackAction}}
	db.rollbackBase = input.BaseGeneration
	db.stagedReview = storedDeployment{Review: review, Intent: db.deploymentIntent}
	return base, err
}

func (s DeploymentStore) ApplyRollback(ctx context.Context, tx ports.TenantTx, plan model.ChangePlan) error {
	db, err := deployTx(tx, plan.Scope)
	if err != nil {
		return err
	}
	row, err := db.plan(ctx, plan.ID)
	if err != nil {
		return err
	}
	return s.AcceptDeployment(ctx, tx, plan, ports.ScopedResource{
		Scope: plan.Scope, Resource: work.ResourceRef{ID: row.SubjectID.Bytes},
	}, db.stagedReview.Review)
}

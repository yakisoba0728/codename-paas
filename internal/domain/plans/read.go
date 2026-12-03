package plans

import (
	"context"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

func (s *Service) Get(ctx context.Context, scope model.TenantScope, request model.RequestID, id model.PlanID) (model.ChangePlan, error) {
	const action = "getChangePlan"
	var plan model.ChangePlan
	err := s.transact(ctx, scope, request, action, func(ctx context.Context, tx ports.TenantTx, rows Rows) error {
		var err error
		plan, err = s.get(ctx, tx, rows, scope.Subject(), id)
		if err != nil {
			return err
		}
		return s.accepted(ctx, tx, action, model.OperationID{})
	})
	if err != nil {
		return model.ChangePlan{}, err
	}
	return plan, nil
}

func (s *Service) get(ctx context.Context, tx ports.TenantTx, rows Rows, subject ports.Principal, id model.PlanID) (model.ChangePlan, error) {
	plan, metadata, err := readPlan(ctx, tx, rows, id, tx.Session().Scope().Ref())
	if err != nil {
		return model.ChangePlan{}, err
	}
	if plan.Subject != subject.ID() || metadata.SubjectKind != subject.Kind() {
		return model.ChangePlan{}, errcode.RES001
	}
	if plan.Phase == model.PlanApplied && EdgeConfiguration(plan.Action) {
		_, err := s.authorizeReviewedEdge(ctx, rows, subject, plan, metadata)
		return plan, err
	}
	input := metadata.Input
	if plan.Phase == model.PlanApplied && ports.IsSupplyPlan(plan.Action) {
		input = nil
	}
	boundary, _, handlerOK, err := s.authorize(ctx, rows, subject, plan.Action, metadata.Resource, input)
	if err != nil {
		return model.ChangePlan{}, err
	}
	if !handlerOK || metadata.Credential != boundary.Access.Credential {
		return model.ChangePlan{}, errcode.AUTH002
	}
	return plan, nil
}

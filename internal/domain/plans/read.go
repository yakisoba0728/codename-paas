package plans

import (
	"context"
	"slices"

	"github.com/codename-dev/codename/internal/domain/policy"
	"github.com/codename-dev/codename/internal/platform/work"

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
	boundary, err := rows.Boundary(ctx, subject, "getChangePlan", metadata.Resource, nil)
	if err != nil {
		return model.ChangePlan{}, err
	}
	access := boundary.Access
	if metadata.Credential != access.Credential || access.Revoked ||
		!policy.Contains(access.Scope, metadata.Resource.Scope) ||
		(access.Target != (work.ID{}) && access.Target != metadata.Resource.Resource.ID) {
		return model.ChangePlan{}, errcode.RES001
	}
	if access.Credential == policy.AI {
		rule, _ := policy.Lookup(plan.Action)
		if !slices.Contains(access.Tools, "read") && !slices.ContainsFunc(rule.Toolsets, func(tool string) bool {
			return slices.Contains(access.Tools, tool)
		}) {
			return model.ChangePlan{}, errcode.AI002
		}
	}
	return plan, nil
}

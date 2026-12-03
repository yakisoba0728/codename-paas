package plans

import (
	"context"
	"slices"

	"github.com/codename-dev/codename/internal/domain/policy"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type ApprovalItem struct {
	ID     work.ID
	PlanID model.PlanID
	Digest work.Digest
}

type ApprovalRequest struct {
	Scope     model.TenantScope
	RequestID model.RequestID
	Session   ports.HumanSession
	Proof     ports.StepUpToken
	Items     []ApprovalItem
	Deny      bool
}

func ApprovalIntent(scope model.ScopeRef, items []ApprovalItem, deny bool) (ports.ActionIntent, error) {
	if !policy.ValidScope(scope) || len(items) == 0 || len(items) > 10 || (deny && len(items) != 1) {
		return ports.ActionIntent{}, errcode.REQ006
	}
	ordered := slices.Clone(items)
	slices.SortFunc(ordered, func(a, b ApprovalItem) int {
		return slices.Compare(a.ID[:], b.ID[:])
	})
	for index, item := range ordered {
		if item.ID == (work.ID{}) || item.PlanID == (model.PlanID{}) || item.Digest == (work.Digest{}) ||
			(index > 0 && item.ID == ordered[index-1].ID) {
			return ports.ActionIntent{}, errcode.REQ006
		}
	}
	action := approvalAction(len(items), deny)
	digest, err := jsonDigest("approval-intent", ordered)
	resource := ports.ScopedResource{Scope: scope}
	if len(items) == 1 {
		resource.Resource.ID = items[0].ID
	}
	return ports.ActionIntent{Action: action, Resource: resource, Digest: digest}, err
}

func approvalAction(count int, deny bool) model.Action {
	if deny {
		return "denyApproval"
	}
	if count > 1 {
		return "approveApprovalBatch"
	}
	return "approveApproval"
}

func (s *Service) DecideApproval(ctx context.Context, request ApprovalRequest) error {
	action := approvalAction(len(request.Items), request.Deny)
	request.Items = slices.Clone(request.Items)
	slices.SortFunc(request.Items, func(left, right ApprovalItem) int {
		return slices.Compare(left.PlanID[:], right.PlanID[:])
	})
	return s.transact(ctx, request.Scope, request.RequestID, action, func(ctx context.Context, tx ports.TenantTx, rows Rows) error {
		intent, err := ApprovalIntent(request.Scope.Ref(), request.Items, request.Deny)
		if err != nil {
			return err
		}
		if err := s.checkApprover(ctx, rows, request.Scope.Subject(), intent); err != nil {
			return err
		}
		for _, item := range request.Items {
			if err := s.checkApprovalItem(ctx, tx, rows, request.Scope.Ref(), item, len(request.Items) > 1, request.Deny); err != nil {
				return err
			}
		}
		receipt, err := s.stepUp.ConsumeInTx(ctx, tx, request.Session, intent, request.Proof)
		if err != nil {
			return err
		}
		return s.writeApproval(ctx, tx, rows, request, action, receipt)
	})
}

func (s *Service) checkApprover(ctx context.Context, rows Rows, principal ports.Principal, intent ports.ActionIntent) error {
	boundary, err := rows.Boundary(ctx, principal, intent.Action, intent.Resource, nil)
	if err != nil {
		return err
	}
	if boundary.Resource.Scope != intent.Resource.Scope || boundary.Resource.Resource.ID != intent.Resource.Resource.ID {
		return errcode.AUTH002
	}
	requirement, err := policy.Evaluate(boundary.Access, principal, intent.Action, boundary.Resource, boundary.Policy, false)
	if err != nil {
		return err
	}
	return requireApprovalMFA(requirement)
}

// The approval path must fail closed if an evaluated rule stops requiring fresh MFA.
func requireApprovalMFA(requirement policy.Requirement) error {
	if requirement != policy.FreshMFA {
		return errcode.AUTH002
	}
	return nil
}

func (s *Service) checkApprovalItem(ctx context.Context, tx ports.TenantTx, rows Rows, scope model.ScopeRef, item ApprovalItem, batch, deny bool) error {
	plan, metadata, err := readPlan(ctx, tx, rows, item.PlanID, scope)
	if err != nil {
		return err
	}
	approval, err := rows.ApprovalForPlan(ctx, plan.ID)
	if err != nil {
		return err
	}
	if err := s.checkPending(plan, approval, item, batch); err != nil {
		return err
	}
	if deny {
		return nil
	}
	subject, err := model.NewSubject(plan.Subject, metadata.SubjectKind)
	if err != nil {
		return errcode.PLATFORM001
	}
	boundary, _, handlerOK, err := s.authorize(ctx, rows, subject, plan.Action, metadata.Resource, metadata.Input)
	if err != nil {
		return err
	}
	if !handlerOK || boundary.Access.Credential != metadata.Credential {
		return errcode.AUTH002
	}
	return checkBoundary(plan, metadata, boundary)
}

func (s *Service) checkPending(plan model.ChangePlan, approval Approval, item ApprovalItem, batch bool) error {
	if plan.Phase != model.PlanAwaitingApproval || approval.PlanID != plan.ID || approval.ID != item.ID ||
		approval.Digest != item.Digest || plan.Digest != item.Digest || approval.Decider != (model.SubjectID{}) ||
		(batch && plan.Risk != model.RiskChange) {
		return errcode.APPROVAL001
	}
	now := s.clock.Now()
	if !plan.ExpiresAt.After(now) || !approval.ExpiresAt.After(now) {
		return errcode.PLAN002
	}
	return nil
}

func (s *Service) writeApproval(ctx context.Context, tx ports.TenantTx, rows Rows, request ApprovalRequest, action model.Action, receipt ports.StepUpReceipt) error {
	phase := model.PlanReady
	if request.Deny {
		phase = model.PlanDenied
	}
	for _, item := range request.Items {
		if err := rows.DecideApproval(ctx, item.PlanID, request.Scope.Subject().ID(), receipt, request.Deny); err != nil {
			return err
		}
		if err := rows.SetPhase(ctx, item.PlanID, phase); err != nil {
			return err
		}
		if err := rows.DeletePending(ctx, item.PlanID); err != nil {
			return err
		}
	}
	return s.accepted(ctx, tx, action, model.OperationID{})
}

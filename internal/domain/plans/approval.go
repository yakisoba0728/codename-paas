package plans

import (
	"context"
	"slices"

	"github.com/codename-dev/codename/internal/domain/plans/deploy"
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
	Scope          model.TenantScope
	RequestID      model.RequestID
	Session        ports.HumanSession
	Proof          ports.StepUpToken
	Items          []ApprovalItem
	Deny           bool
	Batch          bool
	IdempotencyKey string
}

func ApprovalIntent(scope model.ScopeRef, items []ApprovalItem, deny bool) (ports.ActionIntent, error) {
	return approvalIntent(scope, items, deny, len(items) > 1)
}

func ApprovalBatchIntent(scope model.ScopeRef, items []ApprovalItem) (ports.ActionIntent, error) {
	return approvalIntent(scope, items, false, true)
}

func approvalIntent(scope model.ScopeRef, items []ApprovalItem, deny, batch bool) (ports.ActionIntent, error) {
	if !policy.ValidScope(scope) || len(items) == 0 || len(items) > 10 || (deny && (batch || len(items) != 1)) {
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
	action := approvalAction(batch, deny)
	resource := ports.ScopedResource{Scope: scope}
	if !batch {
		resource.Resource.ID = items[0].ID
		return ports.ActionIntent{Action: action, Resource: resource, Digest: items[0].Digest}, nil
	}
	digest, err := jsonDigest("approval-intent", ordered)
	return ports.ActionIntent{Action: action, Resource: resource, Digest: digest}, err
}

func approvalAction(batch, deny bool) model.Action {
	if deny {
		return "denyApproval"
	}
	if batch {
		return "approveApprovalBatch"
	}
	return "approveApproval"
}

func (s *Service) DecideApproval(ctx context.Context, request ApprovalRequest) error {
	batch := request.Batch || len(request.Items) > 1
	action := approvalAction(batch, request.Deny)
	request.Items = slices.Clone(request.Items)
	slices.SortFunc(request.Items, func(left, right ApprovalItem) int {
		return slices.Compare(left.PlanID[:], right.PlanID[:])
	})
	return s.transact(ctx, request.Scope, request.RequestID, action, func(ctx context.Context, tx ports.TenantTx, rows Rows) error {
		intent, err := approvalIntent(request.Scope.Ref(), request.Items, request.Deny, batch)
		if err != nil {
			return err
		}
		if err := s.checkApprover(ctx, rows, request.Scope.Subject(), intent); err != nil {
			return err
		}
		replay, err := s.approvalReplay(ctx, rows, request, intent)
		if err != nil || replay {
			return err
		}
		for _, item := range request.Items {
			if err := s.checkApprovalItem(ctx, tx, rows, request.Scope, item, batch, request.Deny); err != nil {
				return err
			}
		}
		receipt, err := s.stepUp.ConsumeInTx(ctx, tx, request.Session, intent, request.Proof)
		if err != nil {
			return err
		}
		if err := s.writeApproval(ctx, tx, rows, request, action, receipt); err != nil {
			return err
		}
		return s.recordApprovalReplay(ctx, rows, request, intent)
	})
}

func (s *Service) recordApprovalReplay(ctx context.Context, rows Rows, request ApprovalRequest, intent ports.ActionIntent) error {
	if request.IdempotencyKey == "" {
		return nil
	}
	ref, err := s.approvalReplayRef(request, intent.Action)
	if err != nil {
		return err
	}
	return rows.PutIdempotency(ctx, ref, IdempotencyRecord{
		Digest: intent.Digest, PlanID: request.Items[0].PlanID, ExpiresAt: s.clock.Now().Add(idempotencyTTL),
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

func (s *Service) checkApprovalItem(ctx context.Context, tx ports.TenantTx, rows Rows, decider model.TenantScope, item ApprovalItem, batch, deny bool) error {
	plan, metadata, err := readPlan(ctx, tx, rows, item.PlanID, decider.Ref())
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
	// The plan's own subject never approves it, even with a fresh MFA proof.
	if !deny && plan.Subject == decider.Subject().ID() {
		return errcode.AUTH002
	}
	if metadata.SubjectKind == model.SubjectHuman && plan.Action != deploy.ResolveHeldAction {
		return errcode.APPROVAL001
	}
	if deny {
		return nil
	}
	subject, err := model.NewSubject(plan.Subject, metadata.SubjectKind)
	if err != nil {
		return errcode.PLATFORM001
	}
	boundary, requirement, handlerOK, err := s.authorize(ctx, rows, subject, plan.Action, metadata.Resource, metadata.Input)
	if err != nil {
		return err
	}
	if metadata.SubjectKind == model.SubjectHuman && requirement != policy.ApprovalWithFreshMFA {
		return errcode.APPROVAL001
	}
	if !handlerOK || boundary.Access.Credential != metadata.Credential {
		return errcode.AUTH002
	}
	return checkBoundary(plan, metadata, boundary)
}

func (s *Service) checkPending(plan model.ChangePlan, approval Approval, item ApprovalItem, batch bool) error {
	if plan.Phase != model.PlanAwaitingApproval || approval.PlanID != plan.ID || approval.ID != item.ID ||
		approval.Digest != item.Digest || plan.Digest != item.Digest || approval.Decider != (model.SubjectID{}) ||
		(batch && (plan.Risk != model.RiskChange || plan.Irreversible)) {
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

func (s *Service) approvalReplayRef(request ApprovalRequest, action model.Action) (IdempotencyRef, error) {
	key, err := keyDigest(s.key, request.IdempotencyKey)
	return IdempotencyRef{Subject: request.Scope.Subject().ID(), Scope: request.Scope.Ref(), Action: action, Key: key}, err
}

func (s *Service) approvalReplay(ctx context.Context, rows Rows, request ApprovalRequest, intent ports.ActionIntent) (bool, error) {
	if request.IdempotencyKey == "" {
		return false, nil
	}
	ref, err := s.approvalReplayRef(request, intent.Action)
	if err != nil {
		return false, err
	}
	now := s.clock.Now()
	record, err := rows.LockIdempotency(ctx, ref, now)
	if err != nil || !record.ExpiresAt.After(now) {
		return false, err
	}
	if record.Digest != intent.Digest {
		return false, errcode.PLAN004
	}
	return true, nil
}

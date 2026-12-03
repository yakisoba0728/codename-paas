package release

import (
	"context"

	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type BatchApprovalItem struct {
	ID     work.ID
	Digest work.Digest
}

// ApprovalBatch resolves every item in the same scope as the first approval.
func (s *Service) ApprovalBatch(ctx context.Context, ops *PlanOperations, actor ports.Principal, session ports.HumanSession,
	proof ports.StepUpToken, key string, requested []BatchApprovalItem) ([]server.Approval, error) {
	if len(requested) == 0 || len(requested) > 10 {
		return nil, errcode.REQ006
	}
	query, first, err := s.locateApproval(ctx, ops, actor, requested[0].ID)
	if err != nil {
		return nil, err
	}
	ref := query.Scope.Ref()
	ref.ProjectID, ref.EnvironmentID = first.Project, first.Environment
	kind := work.ScopeOrganization
	if first.Environment != (work.ID{}) {
		kind = work.ScopeEnvironment
	} else if first.Project != (work.ID{}) {
		kind = work.ScopeProject
	}
	scope, err := model.NewTenantScope(actor, kind, ref)
	if err != nil {
		return nil, errcode.RES001
	}
	items, err := readBatchItems(ctx, ops, query, first, requested)
	if err != nil {
		return nil, err
	}
	ports.ObserveAuditOrganization(ctx, ref.OrganizationID)
	if err := ops.Service.DecideApproval(ctx, plans.ApprovalRequest{
		Scope: scope, Session: session, RequestID: ports.RequestIDFromContext(ctx), Batch: true,
		Proof: proof, IdempotencyKey: key, Items: items,
	}); err != nil {
		return nil, err
	}
	query.AsOf = s.now().UTC()
	result := make([]server.Approval, 0, len(items))
	for _, item := range items {
		query.ID = item.ID
		row, err := ops.approval(ctx, query)
		if err != nil {
			return nil, err
		}
		view, err := approvalView(query, row)
		if err != nil {
			return nil, err
		}
		result = append(result, view)
	}
	return result, nil
}

func readBatchItems(ctx context.Context, ops *PlanOperations, query ports.ReleaseQuery,
	first ports.ReleaseApprovalRecord, requested []BatchApprovalItem) ([]plans.ApprovalItem, error) {
	items := make([]plans.ApprovalItem, len(requested))
	for i, entry := range requested {
		query.ID = entry.ID
		row := first
		if i != 0 {
			var err error
			row, err = ops.approval(ctx, query)
			if err != nil {
				return nil, err
			}
		}
		if row.Project != first.Project || row.Environment != first.Environment {
			return nil, errcode.RES001
		}
		if row.Digest != entry.Digest {
			return nil, errcode.PLAN001
		}
		items[i] = plans.ApprovalItem{ID: row.ID, PlanID: row.Plan, Digest: row.Digest}
	}
	return items, nil
}

func (s *Service) locateApproval(ctx context.Context, ops *PlanOperations, actor ports.Principal, id work.ID) (ports.ReleaseQuery, ports.ReleaseApprovalRecord, error) {
	orgs, err := ops.Reader.ApprovalOrganizations(ctx, s.install, actor)
	if err != nil {
		return ports.ReleaseQuery{}, ports.ReleaseApprovalRecord{}, err
	}
	for _, org := range orgs {
		query, err := s.approvalQuery(actor, server.UID(org), server.UID(id))
		if err != nil {
			return query, ports.ReleaseApprovalRecord{}, err
		}
		row, err := ops.approval(ctx, query)
		if err == nil || errcode.Of(err) != errcode.RES001 {
			return query, row, err
		}
	}
	return ports.ReleaseQuery{}, ports.ReleaseApprovalRecord{}, errcode.RES001
}

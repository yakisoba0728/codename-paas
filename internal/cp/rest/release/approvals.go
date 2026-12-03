package release

import (
	"context"
	"strings"

	"github.com/codename-dev/codename/internal/cp/rest/internal/paging"
	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func (s *Service) approvalQuery(actor ports.Principal, org, id server.UID) (ports.ReleaseQuery, error) {
	if actor.Kind() != model.SubjectHuman {
		return ports.ReleaseQuery{}, errcode.AUTH002
	}
	scope, err := model.NewTenantScope(actor, work.ScopeOrganization, model.ScopeRef{
		InstallationID: s.install, OrganizationID: work.ID(org),
	})
	if err != nil {
		return ports.ReleaseQuery{}, errcode.REQ001
	}
	return ports.ReleaseQuery{Scope: scope, ID: work.ID(id), Limit: 1, AsOf: s.now().UTC()}, nil
}

func (s *Service) ListApprovals(ctx context.Context, ops *PlanOperations, actor ports.Principal,
	req server.ListApprovalRequestObject) (server.ListApprovalResponseObject, error) {
	const action = "listApproval"
	query, err := s.approvalQuery(actor, req.OrgId, server.UID{})
	if err != nil {
		return nil, err
	}
	limit, err := paging.Limit(req.Params.PageSize)
	if err != nil {
		return nil, err
	}
	query.Limit = int32(limit) + 1
	if req.Params.PageToken != nil {
		if err := s.decodeCursor(action, &query, *req.Params.PageToken); err != nil {
			return nil, err
		}
	}
	body, page, err := historyPage(ctx, s, action, query, ops.Reader.ReleaseApprovals, approvalView)
	return server.ListApproval200JSONResponse{Items: body, NextPageToken: page}, err
}

func (s *Service) GetApproval(ctx context.Context, ops *PlanOperations, actor ports.Principal,
	req server.GetApprovalRequestObject) (server.GetApprovalResponseObject, error) {
	query, err := s.approvalQuery(actor, req.OrgId, req.ApprovalId)
	if err != nil {
		return nil, err
	}
	row, err := ops.approval(ctx, query)
	if err != nil {
		return nil, err
	}
	body, err := approvalView(query, row)
	return server.GetApproval200JSONResponse{
		Body: body, Headers: server.GetApproval200ResponseHeaders{ETag: new(plans.ETag(row.Digest))},
	}, err
}

type ApprovalDecision struct {
	Organization server.UID
	ID           server.UID
	IfMatch      string
	Key          string
	StepUp       string
	Deny         bool
}

func (s *Service) DecideApproval(ctx context.Context, ops *PlanOperations, actor ports.Principal, session ports.HumanSession,
	input ApprovalDecision) (server.Approval, error) {
	query, err := s.approvalQuery(actor, input.Organization, input.ID)
	if err != nil {
		return server.Approval{}, err
	}
	row, err := ops.approval(ctx, query)
	if err != nil {
		return server.Approval{}, err
	}
	match, err := plans.ParseIfMatch(input.IfMatch)
	if err != nil {
		return server.Approval{}, err
	}
	if match != row.Digest {
		return server.Approval{}, errcode.PLAN001
	}
	ref := query.Scope.Ref()
	ref.ProjectID, ref.EnvironmentID = row.Project, row.Environment
	kind := work.ScopeOrganization
	switch {
	case ref.EnvironmentID != (work.ID{}):
		kind = work.ScopeEnvironment
	case ref.ProjectID != (work.ID{}):
		kind = work.ScopeProject
	}
	scope, err := model.NewTenantScope(actor, kind, ref)
	if err != nil {
		return server.Approval{}, errcode.RES001
	}
	proof := secretvalue.New([]byte(input.StepUp))
	defer proof.Destroy()
	if err := ops.Service.DecideApproval(ctx, plans.ApprovalRequest{
		Scope: scope, RequestID: ports.RequestIDFromContext(ctx), Session: session, Proof: proof, Deny: input.Deny,
		IdempotencyKey: input.Key, Items: []plans.ApprovalItem{{ID: row.ID, PlanID: row.Plan, Digest: row.Digest}},
	}); err != nil {
		return server.Approval{}, err
	}
	result, err := ops.approval(ctx, query)
	if err != nil {
		return server.Approval{}, errcode.New(errcode.PLATFORM002, err)
	}
	return approvalView(query, result)
}

func (s PlanOperations) approval(ctx context.Context, query ports.ReleaseQuery) (ports.ReleaseApprovalRecord, error) {
	if query.ID == (work.ID{}) {
		return ports.ReleaseApprovalRecord{}, errcode.REQ001
	}
	rows, err := s.Reader.ReleaseApprovals(ctx, query)
	if err != nil {
		return ports.ReleaseApprovalRecord{}, err
	}
	if len(rows) != 1 {
		return ports.ReleaseApprovalRecord{}, errcode.RES001
	}
	return rows[0], nil
}

func approvalView(query ports.ReleaseQuery, row ports.ReleaseApprovalRecord) (server.Approval, error) {
	ref := query.Scope.Ref()
	ref.ProjectID, ref.EnvironmentID = row.Project, row.Environment
	body := server.Approval{
		ApiVersion: server.CodenameExamplev1alpha1, Kind: "Approval",
		Metadata: scopedMetadata(ref, row.ID, row.CreatedAt, strings.Trim(plans.ETag(row.Digest), "\"")),
		Spec:     server.ApprovalSpec{PlanDigest: "sha256:" + row.Digest.String(), PlanRef: server.UID(row.Plan)},
		Status: &server.ApprovalStatus{
			Conditions: []server.Condition{}, ExpiresAt: row.ExpiresAt, Phase: server.ApprovalStatusPhase(row.Phase),
			ActorRef: optionalID(row.DecidedBy), DecidedAt: row.DecidedAt,
		},
	}
	if row.DecidedAt != nil {
		body.Metadata.UpdatedAt = row.DecidedAt.UTC()
	}
	return body, nil
}

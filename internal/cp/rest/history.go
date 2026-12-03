package rest

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"slices"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type historyItem struct {
	ports.HistoryRecord
	org work.ID
}

func historyOrder(a, b historyItem) int {
	if order := b.At.Compare(a.At); order != 0 {
		return order
	}
	if order := bytes.Compare(b.ID[:], a.ID[:]); order != 0 {
		return order
	}
	if order := bytes.Compare(b.org[:], a.org[:]); order != 0 {
		return order
	}
	return cmp.Compare(b.Kind, a.Kind)
}

func (s *strictServer) history(ctx context.Context, action model.Action, query ports.HistoryQuery,
	size *int, token *string) ([]historyItem, *string, error) {
	if s.deps.History == nil {
		return nil, nil, errcode.PLATFORM001
	}
	if query.ScopeFilter == "installation" {
		return nil, nil, errcode.RES001
	}
	credential := hierarchyCredential(ctx)
	scopeErr := narrowHistoryScope(&query, credential.Scope, credential.Application)
	ports.ObserveAuditOrganization(ctx, query.Scope.OrganizationID)
	if !query.From.IsZero() && !query.Until.IsZero() && !query.From.Before(query.Until) {
		return nil, nil, errcode.REQ001
	}
	if scopeErr != nil {
		return nil, nil, scopeErr
	}
	page, err := s.page(ctx, string(action), query, size, token)
	if err != nil {
		return nil, nil, err
	}
	query.Before, query.BeforeID, query.BeforeOrg, query.BeforeKind = page.after.At, page.after.ID, page.after.Organization, page.after.Kind
	query.Limit = int32(page.limit + 1)
	orgs := []work.ID{query.Scope.OrganizationID}
	if orgs[0] == (work.ID{}) {
		orgs, err = s.memberOrganizations(ctx)
		if err != nil {
			return nil, nil, err
		}
	}
	items := make([]historyItem, 0, page.limit+1)
	for _, org := range orgs {
		query.Scope.OrganizationID = org
		if err := s.authorizeRead(ctx, action, query.Scope, query.Application); err != nil {
			return nil, nil, err
		}
		rows, err := s.deps.History.ReadHistory(ctx, query)
		if err != nil {
			return nil, nil, err
		}
		for _, row := range rows {
			items = append(items, historyItem{HistoryRecord: row, org: org})
		}
		slices.SortFunc(items, historyOrder)
		items = items[:min(len(items), int(query.Limit))]
	}
	if len(items) <= page.limit {
		return items, nil, nil
	}
	last := items[page.limit-1]
	return items[:page.limit], s.nextPage(page, pagePosition{ID: last.ID, Organization: last.org, At: last.At, Kind: last.Kind}), nil
}

func narrowHistoryScope(query *ports.HistoryQuery, grant model.ScopeRef, app work.ID) error {
	for _, pair := range []struct {
		requested *work.ID
		granted   work.ID
	}{
		{&query.Scope.OrganizationID, grant.OrganizationID}, {&query.Scope.ProjectID, grant.ProjectID},
		{&query.Scope.EnvironmentID, grant.EnvironmentID}, {&query.Application, app},
	} {
		if *pair.requested == (work.ID{}) {
			*pair.requested = pair.granted
		} else if pair.granted != (work.ID{}) && *pair.requested != pair.granted {
			return errcode.RES001
		}
	}
	ref := query.Scope
	if (ref.EnvironmentID != (work.ID{}) && ref.ProjectID == (work.ID{})) ||
		(ref.ProjectID != (work.ID{}) && ref.OrganizationID == (work.ID{})) {
		return errcode.REQ001
	}
	return nil
}

func (s *strictServer) listTokens(ctx context.Context, req server.ListTokensRequestObject) (server.ListTokensResponseObject, error) {
	p := req.Params
	ref := s.hierarchyRef(req.OrgId, server.UID{}, server.UID{})
	rows, next, err := s.history(ctx, "listTokens", ports.HistoryQuery{Scope: ref, Kind: "tokens", Filter: string(deref(p.Kind))}, p.PageSize, p.PageToken)
	if err != nil {
		return nil, err
	}
	items := make([]server.TokenMetadata, 0, len(rows))
	for _, row := range rows {
		item := server.TokenMetadata{Uid: server.UID(row.ID), Kind: server.TokenMetadataKind(row.Kind), ExpiresAt: row.At,
			ProjectRef: optionalUID(row.Project), EnvironmentRef: optionalUID(row.Environment)}
		if !row.RevokedAt.IsZero() {
			item.RevokedAt = new(row.RevokedAt)
		}
		if len(row.Scopes) > 0 {
			scopes := make([]server.Scope, 0, len(row.Scopes))
			for _, scope := range row.Scopes {
				scopes = append(scopes, server.Scope(scope))
			}
			item.Scopes = &scopes
		}
		items = append(items, item)
	}
	return server.ListTokens200JSONResponse{Items: items, NextPageToken: next}, nil
}

func (s *strictServer) listAudit(ctx context.Context, req server.ListAuditRequestObject) (server.ListAuditResponseObject, error) {
	p := req.Params
	ref := s.hierarchyRef(req.OrgId, server.UID{}, server.UID{})
	rows, next, err := s.history(ctx, "listAudit", ports.HistoryQuery{Scope: ref, Kind: "audit", Filter: deref(p.Action),
		From: deref(p.From), Until: deref(p.Until)}, p.PageSize, p.PageToken)
	if err != nil {
		return nil, err
	}
	items := make([]server.AuditEntry, 0, len(rows))
	for _, row := range rows {
		item := server.AuditEntry{Uid: server.UID(row.ID), At: row.At, Action: row.Action,
			Result: server.AuditEntryResult(row.Result), ActorRef: optionalUID(row.Actor), RequestId: server.UID(row.Request), PlanRef: optionalUID(row.Plan)}
		var fields struct {
			Code    *string
			PathIDs *map[string]string
			Count   *int64
		}
		if len(row.Payload) != 0 {
			if err := json.Unmarshal(row.Payload, &fields); err != nil {
				return nil, err
			}
		}
		item.Code, item.PathIds, item.Count = fields.Code, fields.PathIDs, fields.Count
		items = append(items, item)
	}
	return server.ListAudit200JSONResponse{Items: items, NextPageToken: next}, nil
}

func (s *strictServer) listOperations(ctx context.Context, req server.ListOperationsRequestObject) (server.ListOperationsResponseObject, error) {
	p := req.Params
	query := ports.HistoryQuery{Kind: "operations", Scope: s.hierarchyRef(deref(p.OrganizationRef), deref(p.ProjectRef), deref(p.EnvironmentRef)),
		Application: uidValue(p.ApplicationRef), Target: uidValue(p.TargetRef), From: deref(p.From), Until: deref(p.Until),
		ScopeFilter: string(deref(p.Scope)), Phases: deref(p.Phase)}
	rows, next, err := s.history(ctx, "listOperations", query, p.PageSize, p.PageToken)
	if err != nil {
		return nil, err
	}
	items := make([]server.Operation, 0, len(rows))
	for _, row := range rows {
		record := row.Operation
		updated := record.CreatedAt
		if record.FinishedAt != nil {
			updated = *record.FinishedAt
		}
		item, err := operationResponse(OperationView{Operation: record.Operation, Subject: record.Subject,
			SubjectKind: record.SubjectKind, Release: record.Release, CreatedAt: record.CreatedAt, UpdatedAt: updated}, ports.RequestIDFromContext(ctx))
		if err != nil {
			return nil, err
		}
		item.Status.FailureClass = record.Failure
		items = append(items, item)
	}
	return server.ListOperations200JSONResponse{Items: items, NextPageToken: next}, nil
}

func (s *strictServer) listEvents(ctx context.Context, req server.ListEventsRequestObject) (server.ListEventsResponseObject, error) {
	p := req.Params
	query := ports.HistoryQuery{Kind: "events", Scope: s.hierarchyRef(deref(p.OrganizationRef), deref(p.ProjectRef), deref(p.EnvironmentRef)),
		Application: uidValue(p.ApplicationRef), Target: uidValue(p.TargetRef), From: deref(p.From), Until: deref(p.Until),
		ScopeFilter: string(deref(p.Scope)), Filter: deref(p.Type)}
	rows, next, err := s.history(ctx, "listEvents", query, p.PageSize, p.PageToken)
	if err != nil {
		return nil, err
	}
	items := make([]server.CloudEvent, 0, len(rows))
	for _, row := range rows {
		var data server.EventData
		if err := json.Unmarshal(row.Payload, &data); err != nil {
			return nil, errcode.New(errcode.PLATFORM001, err)
		}
		items = append(items, server.CloudEvent{Id: server.UID(row.ID), Specversion: "1.0", Time: row.At,
			Type: row.Kind, Source: row.Source, Data: data})
	}
	return server.ListEvents200JSONResponse{Items: items, NextPageToken: next}, nil
}

func deref[T any](p *T) T {
	if p != nil {
		return *p
	}
	var zero T
	return zero
}

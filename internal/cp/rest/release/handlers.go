package release

import (
	"context"
	"github.com/codename-dev/codename/internal/cp/rest/internal/representation"
	"strconv"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func (s *Service) PlanAppDeploy(ctx context.Context, actor ports.Principal, req server.PlanAppDeployRequestObject) (server.PlanAppDeployResponseObject, error) {
	body, err := s.plan(ctx, actor, Application{req.OrgId, req.ProjectId, req.EnvironmentId, req.AppId},
		"planAppDeploy", req.Params.IdempotencyKey, req.Body)
	return server.PlanAppDeploy201JSONResponse{PlanCreatedJSONResponse: body}, err
}

func (s *Service) PlanAppRestart(ctx context.Context, actor ports.Principal, req server.PlanAppRestartRequestObject) (server.PlanCreatedJSONResponse, error) {
	return s.plan(ctx, actor, Application{req.OrgId, req.ProjectId, req.EnvironmentId, req.AppId},
		"planAppRestart", req.Params.IdempotencyKey, req.Body)
}

func (s *Service) PlanReleaseRollback(ctx context.Context, actor ports.Principal, req server.PlanReleaseRollbackRequestObject) (server.PlanReleaseRollbackResponseObject, error) {
	body, err := s.plan(ctx, actor, Application{req.OrgId, req.ProjectId, req.EnvironmentId, req.AppId},
		"planReleaseRollback", req.Params.IdempotencyKey, req.Body)
	return server.PlanReleaseRollback201JSONResponse{PlanCreatedJSONResponse: body}, err
}

func (s *Service) ListRevision(ctx context.Context, actor ports.Principal, req server.ListRevisionRequestObject) (server.ListRevisionResponseObject, error) {
	items, next, err := listHistory(ctx, s, actor, Application{req.OrgId, req.ProjectId, req.EnvironmentId, req.AppId},
		"listRevision", req.Params.PageSize, req.Params.PageToken, s.reader.Revisions, revisionView)
	return server.ListRevision200JSONResponse{Items: items, NextPageToken: next}, err
}

func (s *Service) ListRelease(ctx context.Context, actor ports.Principal, req server.ListReleaseRequestObject) (server.ListReleaseResponseObject, error) {
	items, next, err := listHistory(ctx, s, actor, Application{req.OrgId, req.ProjectId, req.EnvironmentId, req.AppId},
		"listRelease", req.Params.PageSize, req.Params.PageToken, s.reader.Releases, releaseView)
	return server.ListRelease200JSONResponse{Items: items, NextPageToken: next}, err
}

func (s *Service) GetRevision(ctx context.Context, actor ports.Principal, req server.GetRevisionRequestObject) (server.GetRevisionResponseObject, error) {
	body, err := getHistory(ctx, s, actor, Application{req.OrgId, req.ProjectId, req.EnvironmentId, req.AppId},
		"getRevision", req.RevisionId, s.reader.Revisions, revisionView)
	return server.GetRevision200JSONResponse{Body: body, Headers: server.GetRevision200ResponseHeaders{
		ETag: new(strconv.Quote(body.Metadata.ResourceVersion)),
	}}, err
}

func (s *Service) GetRelease(ctx context.Context, actor ports.Principal, req server.GetReleaseRequestObject) (server.GetReleaseResponseObject, error) {
	body, err := getHistory(ctx, s, actor, Application{req.OrgId, req.ProjectId, req.EnvironmentId, req.AppId},
		"getRelease", req.ReleaseId, s.reader.Releases, releaseView)
	return server.GetRelease200JSONResponse{Body: body, Headers: server.GetRelease200ResponseHeaders{
		ETag: new(strconv.Quote(body.Metadata.ResourceVersion)),
	}}, err
}

func listHistory[Row historyRow, View any](ctx context.Context, s *Service, actor ports.Principal, app Application,
	action model.Action, size *int, token *string, read func(context.Context, ports.ReleaseQuery) ([]Row, error),
	view func(ports.ReleaseQuery, Row) (View, error)) ([]View, *string, error) {
	query, err := s.query(ctx, actor, app, action, server.UID{}, size, token)
	if err != nil {
		return nil, nil, err
	}
	return historyPage(ctx, s, action, query, read, view)
}

func getHistory[Row historyRow, View any](ctx context.Context, s *Service, actor ports.Principal, app Application,
	action model.Action, id server.UID, read func(context.Context, ports.ReleaseQuery) ([]Row, error),
	view func(ports.ReleaseQuery, Row) (View, error)) (View, error) {
	var empty View
	if id == (server.UID{}) {
		return empty, errcode.REQ001
	}
	query, err := s.query(ctx, actor, app, action, id, nil, nil)
	if err != nil {
		return empty, err
	}
	rows, err := read(ctx, query)
	if err != nil {
		return empty, err
	}
	if len(rows) == 0 {
		return empty, errcode.RES001
	}
	return view(query, rows[0])
}

type historyRow interface {
	CursorPosition() (work.ID, time.Time)
}

func historyPage[Row historyRow, View any](ctx context.Context, service *Service, action model.Action, query ports.ReleaseQuery,
	read func(context.Context, ports.ReleaseQuery) ([]Row, error), view func(ports.ReleaseQuery, Row) (View, error)) ([]View, *string, error) {
	rows, err := read(ctx, query)
	if err != nil {
		return nil, nil, err
	}
	limit := int(query.Limit) - 1
	items := make([]View, 0, min(len(rows), limit))
	for _, row := range rows[:min(len(rows), limit)] {
		item, err := view(query, row)
		if err != nil {
			return nil, nil, err
		}
		items = append(items, item)
	}
	if len(rows) > limit {
		id, at := rows[limit-1].CursorPosition()
		return items, service.encodeCursor(action, query, id, at), nil
	}
	return items, nil, nil
}

func metadata(query ports.ReleaseQuery, id work.ID, created time.Time, generation int64) server.EnvironmentMetadata {
	ref := query.Scope.Ref()
	return server.EnvironmentMetadata{
		Uid: server.UID(id), Name: id.String(), Org: server.UID(ref.OrganizationID),
		Project: server.UID(ref.ProjectID), Environment: server.UID(ref.EnvironmentID),
		CreatedAt: created, UpdatedAt: created, Generation: generation,
	}
}

func revisionView(query ports.ReleaseQuery, row ports.RevisionRecord) (server.Revision, error) {
	body := server.Revision{
		ApiVersion: server.CodenameExamplev1alpha1, Kind: "Revision",
		Metadata: metadata(query, row.ID, row.CreatedAt, 1),
		Spec: server.RevisionSpec{ApplicationRef: server.UID(query.Application), SpecDigest: row.Digest,
			SourceSha: row.SourceSHA, ArtifactRefs: ids(row.Artifacts), SecretVersionRefs: new(ids(row.Secrets))},
		Status: &server.RevisionStatus{Conditions: []server.Condition{}, Phase: server.CommonPhaseReady, ObservedGeneration: 1},
	}
	var err error
	body.Metadata.ResourceVersion, err = representation.Version(body)
	return body, err
}

func releaseView(query ports.ReleaseQuery, row ports.ReleaseRecord) (server.Release, error) {
	placementIDs := make([]server.UID, 0, len(row.Placements))
	placements := make([]server.ReleasePlacementState, 0, len(row.Placements))
	for _, p := range row.Placements {
		id := server.UID(p.ID)
		placementIDs = append(placementIDs, id)
		placements = append(placements, server.ReleasePlacementState{
			PlacementRef: id, ActiveRevision: optionalID(p.Active), LastHealthyRevision: optionalID(p.LastHealthy),
		})
	}
	targets := make([]server.ReleaseEndpoint, 0, len(row.Targets))
	meta := metadata(query, row.ID, row.CreatedAt, row.Generation)
	for _, t := range row.Targets {
		meta.UpdatedAt = latest(meta.UpdatedAt, t.ObservedAt)
		targets = append(targets, server.ReleaseEndpoint{
			TargetRef: server.UID(t.ID), ObservedAt: new(t.ObservedAt), Phase: new(server.ReleaseEndpointPhase(t.Phase)),
			RevisionRef: optionalID(t.Revision), Ready: t.Phase == "Ready", Serving: new(t.Revision != (work.ID{})),
		})
	}
	body := server.Release{
		ApiVersion: server.CodenameExamplev1alpha1, Kind: "Release", Metadata: meta,
		Spec: server.ReleaseSpec{RevisionRef: server.UID(row.Revision), PlacementRefs: placementIDs},
		Status: &server.ReleaseStatus{Conditions: []server.Condition{}, Phase: server.ReleaseStatusPhase(row.Phase),
			ObservedGeneration: int(row.ObservedGeneration), Placements: &placements, Targets: &targets},
	}
	var err error
	body.Metadata.ResourceVersion, err = representation.Version(body)
	return body, err
}

func latest(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func optionalID(id work.ID) *server.UID {
	if id == (work.ID{}) {
		return nil
	}
	return new(server.UID(id))
}

func ids(input []work.ID) []server.UID {
	out := make([]server.UID, 0, len(input))
	for _, id := range input {
		out = append(out, server.UID(id))
	}
	return out
}

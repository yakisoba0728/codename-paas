package release

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type fixtureHistoryReader struct {
	ports.ReleaseReader
	queries []ports.ReleaseQuery
	rows    []ports.RevisionRecord
}

func (r *fixtureHistoryReader) Revisions(_ context.Context, q ports.ReleaseQuery) ([]ports.RevisionRecord, error) {
	r.queries = append(r.queries, q)
	return r.rows, nil
}

type fixtureHistoryAuthorizer struct {
	ports.Authorizer
	allowed bool
	last    ports.ScopedResource
}

func (a *fixtureHistoryAuthorizer) Decide(_ context.Context, _ ports.Principal, _ model.Action, resource ports.ScopedResource, _ ports.PolicySnapshot) (ports.Decision, error) {
	a.last = resource
	return ports.Decision{Allowed: a.allowed}, nil
}

func fixtureHistory(t *testing.T) (*Service, ports.Principal, server.ListRevisionRequestObject, *fixtureHistoryReader, *fixtureHistoryAuthorizer) {
	t.Helper()
	actor, err := model.NewSubject(model.SubjectID{1}, model.SubjectHuman)
	if err != nil {
		t.Fatal(err)
	}
	reader := new(fixtureHistoryReader)
	authorizer := &fixtureHistoryAuthorizer{allowed: true}
	now := func() time.Time { return time.Unix(100, 123456789) }
	service, err := New(reader, authorizer, func(context.Context, ports.TenantScope) (work.Generation, error) {
		return 5, nil
	}, nil, work.ID{2}, work.Digest{3}, now)
	if err != nil {
		t.Fatal(err)
	}
	req := server.ListRevisionRequestObject{OrgId: server.UID{4}, ProjectId: server.UID{5}, EnvironmentId: server.UID{6}, AppId: server.UID{7}}
	return service, actor, req, reader, authorizer
}

func TestRevisionHistoryAuthorizationDenialStopsStorageRead(t *testing.T) {
	s, actor, req, reader, auth := fixtureHistory(t)
	auth.allowed = false
	if _, err := s.ListRevision(t.Context(), actor, req); !errors.Is(err, errcode.RES001) {
		t.Fatalf("denied history error = %v, want %v", err, errcode.RES001)
	}
	if len(reader.queries) != 0 || auth.last.Scope.OrganizationID != work.ID(req.OrgId) ||
		auth.last.Scope.EnvironmentID != work.ID(req.EnvironmentId) || auth.last.Resource.ID != work.ID(req.AppId) {
		t.Fatalf("denied history produced %d queries and authorization for %+v", len(reader.queries), auth.last)
	}
}

func TestRevisionHistoryCursorUsesLastReturnedRowAndOriginalSnapshot(t *testing.T) {
	s, actor, req, reader, _ := fixtureHistory(t)
	req.Params.PageSize = new(1)
	newer := ports.RevisionRecord{ID: work.ID{8}, CreatedAt: time.Unix(90, 0)}
	older := ports.RevisionRecord{ID: work.ID{9}, CreatedAt: time.Unix(80, 0)}
	reader.rows = []ports.RevisionRecord{newer, older}

	first, err := s.ListRevision(t.Context(), actor, req)
	if err != nil {
		t.Fatal(err)
	}
	page := first.(server.ListRevision200JSONResponse)
	if len(page.Items) != 1 || page.Items[0].Metadata.Uid != server.UID(newer.ID) || page.NextPageToken == nil {
		t.Fatalf("incorrect first page: %+v", page)
	}
	if q := reader.queries[0]; q.Limit != 2 || q.Application != work.ID(req.AppId) || q.Scope.Subject() != actor {
		t.Fatalf("incorrect scoped query: %+v", q)
	}

	req.Params.PageToken = page.NextPageToken
	reader.rows = []ports.RevisionRecord{older}
	s.now = func() time.Time { return time.Unix(101, 0) }
	second, err := s.ListRevision(t.Context(), actor, req)
	if err != nil {
		t.Fatal(err)
	}
	page = second.(server.ListRevision200JSONResponse)
	if len(page.Items) != 1 || page.Items[0].Metadata.Uid != server.UID(older.ID) || page.NextPageToken != nil {
		t.Fatalf("incorrect last page: %+v", page)
	}
	q := reader.queries[1]
	if q.Before != newer.ID || !q.BeforeTime.Equal(newer.CreatedAt) || !q.AsOf.Equal(reader.queries[0].AsOf) {
		t.Fatalf("cursor changed the history position or snapshot: %+v", q)
	}
}

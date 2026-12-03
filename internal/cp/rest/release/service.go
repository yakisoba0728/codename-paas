// Package release serves the application-scoped release and revision operations.
package release

import (
	"context"
	"strconv"
	"time"

	"github.com/codename-dev/codename/internal/cp/rest/internal/paging"
	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type PolicyGeneration func(context.Context, ports.TenantScope) (work.Generation, error)

// Planner owns transactional authorization, review, idempotency and audit.
type Planner interface {
	PlanRelease(context.Context, plans.CreateRequest) (server.ChangePlan, error)
}

type Service struct {
	reader     ports.ReleaseReader
	authorizer ports.Authorizer
	generation PolicyGeneration
	planner    Planner
	install    work.ID
	cursorKey  work.Digest
	now        func() time.Time
}

func New(reader ports.ReleaseReader, authorizer ports.Authorizer, generation PolicyGeneration, planner Planner,
	installation work.ID, cursorKey work.Digest, now func() time.Time) (*Service, error) {
	if reader == nil || authorizer == nil || generation == nil || installation == (work.ID{}) ||
		cursorKey == (work.Digest{}) || now == nil {
		return nil, errcode.REQ006
	}
	return &Service{reader, authorizer, generation, planner, installation, cursorKey, now}, nil
}

type Application struct {
	Organization, Project, Environment, ID server.UID
}

func (s *Service) scope(actor ports.Principal, app Application) (ports.TenantScope, error) {
	scope, err := model.NewTenantScope(actor, work.ScopeEnvironment, model.ScopeRef{
		InstallationID: s.install, OrganizationID: work.ID(app.Organization),
		ProjectID: work.ID(app.Project), EnvironmentID: work.ID(app.Environment),
	})
	if err != nil || app.ID == (server.UID{}) {
		return ports.TenantScope{}, errcode.REQ001
	}
	return scope, nil
}

func (s *Service) query(ctx context.Context, actor ports.Principal, app Application, action model.Action,
	id server.UID, size *int, token *string) (ports.ReleaseQuery, error) {
	scope, err := s.scope(actor, app)
	if err != nil {
		return ports.ReleaseQuery{}, err
	}
	generation, err := s.generation(ctx, scope)
	if err != nil {
		return ports.ReleaseQuery{}, err
	}
	decision, err := s.authorizer.Decide(ctx, actor, action, ports.ScopedResource{
		Scope: scope.Ref(), Resource: work.ResourceRef{ID: work.ID(app.ID)},
	}, ports.PolicySnapshot{Generation: generation, Risk: model.RiskRead})
	if err != nil {
		return ports.ReleaseQuery{}, err
	}
	if !decision.Allowed {
		return ports.ReleaseQuery{}, errcode.RES001
	}
	query := ports.ReleaseQuery{
		Scope: scope, Application: work.ID(app.ID), ID: work.ID(id), Limit: 1,
		AsOf: s.now().UTC().Truncate(time.Microsecond),
	}
	if id != (server.UID{}) {
		return query, nil
	}
	limit := 50
	if size != nil {
		limit = *size
	}
	if limit < 1 || limit > 100 {
		return ports.ReleaseQuery{}, errcode.REQ001
	}
	query.Limit = int32(limit) + 1
	if token != nil {
		err = s.decodeCursor(action, &query, *token)
	}
	return query, err
}

func (s *Service) cursor(action model.Action, query ports.ReleaseQuery) paging.Binding {
	return paging.Binding{Key: s.cursorKey, Domain: "codename/release-history/v1/", Action: action,
		Scope: query.Scope, Target: query.Application}
}

func (s *Service) encodeCursor(action model.Action, query ports.ReleaseQuery, id work.ID, created time.Time) *string {
	return s.cursor(action, query).Encode(query.AsOf, created, id)
}

func (s *Service) decodeCursor(action model.Action, query *ports.ReleaseQuery, token string) error {
	asOf, before, id, err := s.cursor(action, *query).Decode(query.AsOf, token)
	if err != nil {
		return err
	}
	if asOf.UnixMicro() < 0 || before.UnixMicro() < 0 {
		return errcode.REQ001
	}
	query.AsOf, query.BeforeTime, query.Before = asOf, before, id
	return nil
}

func (s *Service) plan(ctx context.Context, actor ports.Principal, app Application, action model.Action,
	key string, body any) (server.PlanCreatedJSONResponse, error) {
	if s.planner == nil {
		return server.PlanCreatedJSONResponse{}, errcode.PLATFORM001
	}
	scope, err := s.scope(actor, app)
	if err != nil {
		return server.PlanCreatedJSONResponse{}, err
	}
	return planResponse(ctx, s.planner, plans.CreateRequest{
		Scope: scope, RequestID: ports.RequestIDFromContext(ctx), Action: action,
		Target: work.ID(app.ID), Input: body, IdempotencyKey: key,
	})
}

func CreatedPlan(plan server.ChangePlan) server.PlanCreatedJSONResponse {
	return server.PlanCreatedJSONResponse{Body: plan, Headers: server.PlanCreatedResponseHeaders{
		ETag: new(strconv.Quote(plan.Status.Digest)), Location: new("/api/v1/change-plans/" + plan.Metadata.Uid.String()),
	}}
}

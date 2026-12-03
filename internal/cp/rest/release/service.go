// Package release serves the application-scoped release and revision operations.
package release

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"math"
	"strconv"
	"time"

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

const cursorSize = 8 + 8 + len(work.ID{}) + sha256.Size

func (s *Service) cursorMAC(action model.Action, query ports.ReleaseQuery, data []byte) []byte {
	mac := hmac.New(sha256.New, s.cursorKey[:])
	_, _ = mac.Write([]byte("codename/release-history/v1/" + action))
	ref := query.Scope.Ref()
	for _, id := range []work.ID{ref.InstallationID, ref.OrganizationID, ref.ProjectID, ref.EnvironmentID,
		query.Application, work.ID(query.Scope.Subject().ID())} {
		_, _ = mac.Write(id[:])
	}
	_, _ = mac.Write([]byte{byte(query.Scope.Subject().Kind())})
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}

func (s *Service) encodeCursor(action model.Action, query ports.ReleaseQuery, id work.ID, created time.Time) *string {
	data := make([]byte, 0, cursorSize)
	data = binary.BigEndian.AppendUint64(data, uint64(query.AsOf.UnixMicro()))
	data = binary.BigEndian.AppendUint64(data, uint64(created.UnixMicro()))
	data = append(data, id[:]...)
	data = append(data, s.cursorMAC(action, query, data)...)
	return new(base64.RawURLEncoding.EncodeToString(data))
}

func (s *Service) decodeCursor(action model.Action, query *ports.ReleaseQuery, token string) error {
	data, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(data) != cursorSize {
		return errcode.REQ001
	}
	payload, signature := data[:cursorSize-sha256.Size], data[cursorSize-sha256.Size:]
	if !hmac.Equal(signature, s.cursorMAC(action, *query, payload)) {
		return errcode.REQ001
	}
	asOf, ok := cursorTime(data[:8])
	if !ok {
		return errcode.REQ001
	}
	before, ok := cursorTime(data[8:16])
	if !ok {
		return errcode.REQ001
	}
	id := work.ID(data[16 : 16+len(work.ID{})])
	if asOf.After(query.AsOf) || query.AsOf.Sub(asOf) >= 15*time.Minute || before.After(asOf) || id == (work.ID{}) {
		return errcode.REQ001
	}
	query.AsOf, query.BeforeTime, query.Before = asOf, before, id
	return nil
}

func cursorTime(data []byte) (time.Time, bool) {
	micros := binary.BigEndian.Uint64(data)
	if micros > math.MaxInt64 {
		return time.Time{}, false
	}
	return time.UnixMicro(int64(micros)).UTC(), true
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
	plan, err := s.planner.PlanRelease(ctx, plans.CreateRequest{
		Scope: scope, RequestID: ports.RequestIDFromContext(ctx), Action: action,
		Target: work.ID(app.ID), Input: body, IdempotencyKey: key,
	})
	if err != nil {
		return server.PlanCreatedJSONResponse{}, err
	}
	return CreatedPlan(plan), nil
}

func CreatedPlan(plan server.ChangePlan) server.PlanCreatedJSONResponse {
	return server.PlanCreatedJSONResponse{Body: plan, Headers: server.PlanCreatedResponseHeaders{
		ETag: new(strconv.Quote(plan.Status.Digest)), Location: new("/api/v1/change-plans/" + plan.Metadata.Uid.String()),
	}}
}

func version(body any) (string, error) {
	data, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	return work.Digest(sha256.Sum256(data)).String(), nil
}

package rest

import (
	"context"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type TailnetJoinClaim func(context.Context, ports.TenantScope, ports.HumanSession, work.ID, model.OperationID, ports.StepUpToken) (secretvalue.Value, time.Time, error)

func (s *strictServer) issueTailnetJoin(ctx context.Context, req server.IssueTailnetJoinRequestObject) (server.IssueTailnetJoinResponseObject, error) {
	if !s.tailnetReady(ctx) {
		return nil, errcode.PLATFORM002
	}
	scope, err := s.edgeScope(ctx, req.OrgId, server.UID{}, server.UID{})
	if err != nil {
		return nil, err
	}
	proof := secretvalue.New([]byte(stepUpPrefix + req.Params.CodenameStepUp))
	defer proof.Destroy()
	value, expires, err := s.deps.Edge.TailnetClaim(ctx, scope, authSession(ctx).session,
		work.ID(req.ServerId), model.OperationID(req.Body.OperationRef), proof)
	if err != nil {
		return nil, err
	}
	key, err := revealOnce(value)
	return server.IssueTailnetJoin201JSONResponse{Body: server.JoinMaterialIssued{AuthKey: key, ExpiresAt: expires},
		Headers: server.IssueTailnetJoin201ResponseHeaders{CacheControl: new("no-store")}}, err
}

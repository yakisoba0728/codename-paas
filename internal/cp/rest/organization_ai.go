package rest

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"math"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func (s *strictServer) disableAI(ctx context.Context, req server.DisableAIRequestObject) (server.DisableAIResponseObject, error) {
	result, err := s.changeAI(ctx, req.OrgId, *req.Body, req.Params.IdempotencyKey, "", true)
	return server.DisableAI200JSONResponse(result), err
}

func (s *strictServer) enableAI(ctx context.Context, req server.EnableAIRequestObject) (server.EnableAIResponseObject, error) {
	result, err := s.changeAI(ctx, req.OrgId, *req.Body, req.Params.IdempotencyKey, req.Params.CodenameStepUp, false)
	return server.EnableAI200JSONResponse(result), err
}

func (s *strictServer) changeAI(ctx context.Context, organization server.UID, input server.BaseGeneration, key, proof string, disabled bool) (server.AIDisabled, error) {
	if s.deps.OrganizationAI == nil || s.deps.Identity == nil {
		return server.AIDisabled{}, errcode.PLATFORM001
	}
	if input.BaseGeneration < 1 {
		return server.AIDisabled{}, errcode.REQ006
	}
	ref := s.hierarchyRef(organization, server.UID{}, server.UID{})
	scope, err := tenantScope(Principal(ctx), ref)
	if err != nil {
		return server.AIDisabled{}, err
	}
	data, err := json.Marshal(input)
	if err != nil {
		return server.AIDisabled{}, err
	}
	action := model.Action("enableAI")
	if disabled {
		action = "disableAI"
	}
	intent := ports.ActionIntent{Action: action, Digest: sha256.Sum256(data), Resource: ports.ScopedResource{
		Scope: ref, Resource: work.ResourceRef{ID: ref.OrganizationID},
	}}
	change := ports.OrganizationAIChange{Scope: scope, Intent: intent, BaseGeneration: work.Generation(input.BaseGeneration),
		IdempotencyKey: key, Disabled: disabled}
	var verify func(context.Context, ports.TenantTx) error
	if !disabled {
		token := secretvalue.New([]byte(stepUpPrefix + proof))
		defer token.Destroy()
		verify = func(ctx context.Context, tx ports.TenantTx) error {
			_, err := s.deps.Identity.service.ConsumeInTx(ctx, tx, authSession(ctx).session, intent, token)
			return err
		}
	}
	generation, err := s.deps.OrganizationAI.SetOrganizationAI(ctx, change, verify)
	if err != nil {
		return server.AIDisabled{}, err
	}
	if generation > math.MaxInt64 {
		return server.AIDisabled{}, errcode.PLATFORM001
	}
	return server.AIDisabled{Disabled: disabled, PolicyGeneration: int64(generation)}, nil
}

package rest

import (
	"context"
	"crypto/sha256"
	"strconv"

	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func (s *strictServer) createSupplyPlan(ctx context.Context, request plans.CreateRequest, generation int64) (server.PlanCreatedJSONResponse, error) {
	if generation < 0 || request.Target == (work.ID{}) {
		return server.PlanCreatedJSONResponse{}, errcode.REQ006
	}
	request.RequestID = ports.RequestIDFromContext(ctx)
	request.ExpectedGeneration = new(work.Generation(generation))
	body, err := s.deps.PlanOperations.PlanRelease(ctx, request)
	if err != nil {
		return server.PlanCreatedJSONResponse{}, err
	}
	return server.PlanCreatedJSONResponse{Body: body, Headers: server.PlanCreatedResponseHeaders{
		ETag: new(strconv.Quote(body.Status.Digest)), Location: new("/api/v1/change-plans/" + body.Metadata.Uid.String()),
	}}, nil
}

func supplyNamedID(scope model.ScopeRef, action model.Action, name string) work.ID {
	hash := sha256.New()
	_, _ = hash.Write([]byte("codename/supply-name/v1/" + action + "\x00"))
	for _, id := range []work.ID{scope.InstallationID, scope.OrganizationID, scope.ProjectID, scope.EnvironmentID} {
		_, _ = hash.Write(id[:])
	}
	_, _ = hash.Write([]byte(name))
	id := work.ID(hash.Sum(nil)[:16])
	id[6] = (id[6] & 0x0f) | 0x80
	id[8] = (id[8] & 0x3f) | 0x80
	return id
}

func (s *strictServer) planNamedSupply(ctx context.Context, scope ports.TenantScope, action model.Action,
	name, key string, input any, generation int64,
) (server.PlanCreatedJSONResponse, error) {
	id, err := s.deps.Supply.Reader.NamedSupplyID(ctx, scope, action, name)
	if err != nil {
		return server.PlanCreatedJSONResponse{}, err
	}
	if id == (work.ID{}) {
		id = supplyNamedID(scope.Ref(), action, name)
	}
	return s.createSupplyPlan(ctx, plans.CreateRequest{Scope: scope, Action: action, Target: id, Input: input, IdempotencyKey: key}, generation)
}

func (s *strictServer) planBuildPoolSet(ctx context.Context, req server.PlanBuildPoolSetRequestObject) (server.PlanBuildPoolSetResponseObject, error) {
	const action = ports.PlanBuildPoolSet
	scope, err := s.supplyScope(ctx, req.OrgId, server.UID{}, server.UID{})
	if err != nil {
		return nil, err
	}
	b := req.Body
	refs := make([]work.ID, 0, len(b.Spec.ServerRefs))
	for _, ref := range b.Spec.ServerRefs {
		refs = append(refs, work.ID(ref))
	}
	if b.Spec.MaxConcurrent < 1 || b.Spec.MaxConcurrent > 32 {
		return nil, errcode.REQ006
	}
	input := ports.SupplyPoolPlan{Name: b.Name, BaseGeneration: int64(b.BaseGeneration), Spec: ports.SupplyPoolSpec{
		Architecture: string(b.Spec.Architecture), MaxConcurrent: int32(b.Spec.MaxConcurrent), ServerRefs: refs,
	}}
	response, err := s.planNamedSupply(ctx, scope, action, b.Name, req.Params.IdempotencyKey, input, input.BaseGeneration)
	return server.PlanBuildPoolSet201JSONResponse{PlanCreatedJSONResponse: response}, err
}

func (s *strictServer) planRegistrySet(ctx context.Context, req server.PlanRegistrySetRequestObject) (server.PlanRegistrySetResponseObject, error) {
	const action = ports.PlanRegistrySet
	b := req.Body
	// The store checks the origin again; refusing it here keeps an internal destination out of every plan record.
	if _, err := ports.ApproveDestination(b.Origin); err != nil {
		return nil, errcode.Invalid("/origin")
	}
	scope, err := s.supplyScope(ctx, req.OrgId, server.UID{}, server.UID{})
	if err != nil {
		return nil, err
	}
	input := ports.SupplyRegistryPlan{Name: b.Name, Origin: b.Origin, Repository: b.Repository, BaseGeneration: int64(b.BaseGeneration),
		PullCredentialRef: (*work.ID)(b.PullCredentialRef), PushCredentialRef: (*work.ID)(b.PushCredentialRef)}
	response, err := s.planNamedSupply(ctx, scope, action, b.Name, req.Params.IdempotencyKey, input, input.BaseGeneration)
	return server.PlanRegistrySet201JSONResponse{PlanCreatedJSONResponse: response}, err
}

func (s *strictServer) planSourceConnect(ctx context.Context, req server.PlanSourceConnectRequestObject) (server.PlanSourceConnectResponseObject, error) {
	const action = ports.PlanSourceConnect
	scope, err := s.supplyScope(ctx, req.OrgId, server.UID{}, server.UID{})
	if err != nil {
		return nil, err
	}
	b := req.Body
	if b == nil || !validate.ApprovedGitBranch(b.ApprovedBranch) {
		return nil, errcode.REQ006
	}
	input := ports.SupplySourcePlan{Name: b.Name, AppID: b.AppId, InstallationID: b.InstallationId,
		RepositoryID: b.RepositoryId, ApprovedBranch: b.ApprovedBranch, BaseGeneration: int64(b.BaseGeneration),
		PrivateKeyRef: work.ID(b.PrivateKeyRef), WebhookSecretRef: work.ID(b.WebhookSecretRef)}
	response, err := s.planNamedSupply(ctx, scope, action, b.Name, req.Params.IdempotencyKey, input, input.BaseGeneration)
	return server.PlanSourceConnect201JSONResponse{PlanCreatedJSONResponse: response}, err
}

func (s *strictServer) planArtifactSubmit(ctx context.Context, req server.PlanArtifactSubmitRequestObject) (server.PlanArtifactSubmitResponseObject, error) {
	scope, err := s.supplyScope(ctx, req.OrgId, req.ProjectId, req.EnvironmentId)
	if err != nil {
		return nil, err
	}
	b := req.Body
	digest, err := requestDigest(b.Digest)
	if err != nil || digest == (work.Digest{}) {
		return nil, errcode.REQ006
	}
	app, registry := work.ID(req.AppId), work.ID(b.RegistryRef)
	input := ports.SupplyArtifactPlan{Digest: digest, RegistryRef: registry, SourceSHA: b.SourceSha, BaseGeneration: b.BaseGeneration}
	request := plans.CreateRequest{Scope: scope, Action: ports.PlanArtifactSubmit,
		Target: app, Input: input, IdempotencyKey: req.Params.IdempotencyKey}
	request.PrepareInput = func(ctx context.Context, tx ports.TenantTx) (any, error) {
		platforms, generation, err := s.deps.Supply.InspectArtifact(ctx, tx, app, registry, digest, b.BaseGeneration)
		input.Platforms, input.RegistryGeneration = platforms, generation
		return input, err
	}
	response, err := s.createSupplyPlan(ctx, request, input.BaseGeneration)
	return server.PlanArtifactSubmit201JSONResponse{PlanCreatedJSONResponse: response}, err
}

func (s *strictServer) planSecretSet(ctx context.Context, req server.PlanSecretSetRequestObject) (server.PlanSecretSetResponseObject, error) {
	b := req.Body
	value := secretString(b.Value)
	b.Value = nil
	defer value.Destroy()
	if s.deps.Supply.StageSecret == nil {
		return nil, errcode.PLATFORM002
	}
	if value == (ports.WriteOnlyValue{}) {
		return nil, errcode.REQ006
	}
	scope, err := s.resolveSecretScope(ctx, req.OrgId, b.ProjectRef, b.EnvironmentRef)
	if err != nil {
		return nil, err
	}
	id, err := s.deps.Supply.Reader.SecretKeyID(ctx, scope, b.Key)
	if err != nil {
		return nil, err
	}
	const action = ports.PlanSecretSet
	if id == (work.ID{}) {
		id = supplyNamedID(scope.Ref(), action, b.Key)
	}
	input := ports.SupplySecretValuePlan{Key: b.Key, Purpose: ports.SecretPurpose(b.Purpose), BaseGeneration: int64(b.BaseGeneration)}
	request := plans.CreateRequest{Scope: scope, Action: action, Target: id, Input: input, IdempotencyKey: req.Params.IdempotencyKey}
	request.BindInput = func(plan work.ID) any {
		input.Promotion = ports.SecretPromotionBinding{Stage: ports.StagedValueRef(plan), Version: ports.SecretVersionRef{
			SecretID: id, VersionID: plan, Purpose: input.Purpose,
		}}
		return input
	}
	request.Stage = func(ctx context.Context, tx ports.TenantTx, plan model.ChangePlan) error {
		return s.deps.Supply.StageSecret(ctx, tx, ports.PlanRef(plan.ID), value)
	}
	response, err := s.createSupplyPlan(ctx, request, input.BaseGeneration)
	return server.PlanSecretSet201JSONResponse{PlanCreatedJSONResponse: response}, err
}

func (s *strictServer) planSecretBind(ctx context.Context, req server.PlanSecretBindRequestObject) (server.PlanSecretBindResponseObject, error) {
	b := req.Body
	org, err := s.supplyScope(ctx, req.OrgId, server.UID{}, server.UID{})
	if err != nil {
		return nil, err
	}
	app := work.ID(b.ApplicationRef)
	scope, err := s.deps.Supply.Reader.ApplicationScope(ctx, org, app)
	if err != nil {
		return nil, err
	}
	input := ports.SupplySecretBindPlan{SecretRef: work.ID(req.SecretRefId), Service: b.Service, Key: b.Key,
		Delivery: string(b.Delivery), Version: int64(b.Version), BaseGeneration: b.BaseGeneration}
	response, err := s.createSupplyPlan(ctx, plans.CreateRequest{Scope: scope, Action: ports.PlanSecretBind,
		Target: app, Input: input, IdempotencyKey: req.Params.IdempotencyKey}, input.BaseGeneration)
	return server.PlanSecretBind201JSONResponse{PlanCreatedJSONResponse: response}, err
}

func (s *strictServer) planSecretRevoke(ctx context.Context, req server.PlanSecretRevokeRequestObject) (server.PlanSecretRevokeResponseObject, error) {
	scope, err := s.secretScope(ctx, req.OrgId, req.SecretRefId)
	if err != nil {
		return nil, err
	}
	input := ports.SupplySecretRevokePlan{BaseGeneration: int64(req.Body.BaseGeneration)}
	response, err := s.createSupplyPlan(ctx, plans.CreateRequest{Scope: scope, Action: ports.PlanSecretRevoke,
		Target: work.ID(req.SecretRefId), Input: input, IdempotencyKey: req.Params.IdempotencyKey}, input.BaseGeneration)
	return server.PlanSecretRevoke201JSONResponse{PlanCreatedJSONResponse: response}, err
}

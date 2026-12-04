package rest

import (
	"context"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func (s *strictServer) getBuildPool(ctx context.Context, req server.GetBuildPoolRequestObject) (server.GetBuildPoolResponseObject, error) {
	scope, err := s.supplyScope(ctx, req.OrgId, server.UID{}, server.UID{})
	if err != nil {
		return nil, err
	}
	row, err := supplyGet(ctx, scope, req.BuildPoolId, "getBuildPool", s.deps.Supply.Reader.BuildPools)
	if err != nil {
		return nil, err
	}
	return server.GetBuildPool200JSONResponse{Body: buildPoolView(req.OrgId, row),
		Headers: server.GetBuildPool200ResponseHeaders{ETag: supplyETag(row.SupplyMetadata)}}, nil
}

func (s *strictServer) listBuildPool(ctx context.Context, req server.ListBuildPoolRequestObject) (server.ListBuildPoolResponseObject, error) {
	scope, err := s.supplyScope(ctx, req.OrgId, server.UID{}, server.UID{})
	if err != nil {
		return nil, err
	}
	query := ports.SupplyQuery{Scope: scope, Action: "listBuildPool"}
	items, next, err := supplyList(ctx, s.deps.Supply.CursorKey, query, req.Params.PageSize, req.Params.PageToken,
		s.deps.Supply.Reader.BuildPools, func(row ports.BuildPoolRecord) (work.ID, server.BuildPool) {
			return row.ID, buildPoolView(req.OrgId, row)
		})
	return server.ListBuildPool200JSONResponse{Items: items, NextPageToken: next}, err
}

func (s *strictServer) getArtifact(ctx context.Context, req server.GetArtifactRequestObject) (server.GetArtifactResponseObject, error) {
	scope, err := s.supplyScope(ctx, req.OrgId, req.ProjectId, req.EnvironmentId)
	if err != nil {
		return nil, err
	}
	row, err := supplyGet(ctx, scope, req.ArtifactId, "getArtifact", s.deps.Supply.Reader.Artifacts)
	if err != nil {
		return nil, err
	}
	return server.GetArtifact200JSONResponse{Body: artifactView(scope.Ref(), row),
		Headers: server.GetArtifact200ResponseHeaders{ETag: supplyETag(row.SupplyMetadata)}}, nil
}

func (s *strictServer) listArtifact(ctx context.Context, req server.ListArtifactRequestObject) (server.ListArtifactResponseObject, error) {
	scope, err := s.supplyScope(ctx, req.OrgId, req.ProjectId, req.EnvironmentId)
	if err != nil {
		return nil, err
	}
	application := uidValue(req.Params.ApplicationRef)
	if req.Params.ApplicationRef != nil && application == (work.ID{}) {
		return nil, errcode.REQ006
	}
	query := ports.SupplyQuery{Scope: scope, Action: "listArtifact", Application: application}
	items, next, err := supplyList(ctx, s.deps.Supply.CursorKey, query, req.Params.PageSize, req.Params.PageToken,
		s.deps.Supply.Reader.Artifacts, func(row ports.ArtifactRecord) (work.ID, server.Artifact) {
			return row.ID, artifactView(scope.Ref(), row)
		})
	return server.ListArtifact200JSONResponse{Items: items, NextPageToken: next}, err
}

func (s *strictServer) getRegistry(ctx context.Context, req server.GetRegistryRequestObject) (server.GetRegistryResponseObject, error) {
	row, err := supplyOrgGet(ctx, s, req.OrgId, req.RegistryId, "getRegistry", s.deps.Supply.Reader.Registries)
	return server.GetRegistry200JSONResponse{Body: registryView(row),
		Headers: server.GetRegistry200ResponseHeaders{ETag: supplyETag(row.SupplyMetadata)}}, err
}

func (s *strictServer) listRegistry(ctx context.Context, req server.ListRegistryRequestObject) (server.ListRegistryResponseObject, error) {
	items, next, err := supplyOrgList(ctx, s, req.OrgId, "listRegistry", req.Params.PageSize, req.Params.PageToken,
		s.deps.Supply.Reader.Registries, func(row ports.RegistryRecord) (work.ID, server.RegistrySummary) {
			return row.ID, registryView(row)
		})
	return server.ListRegistry200JSONResponse{Items: items, NextPageToken: next}, err
}

func (s *strictServer) getSource(ctx context.Context, req server.GetSourceRequestObject) (server.GetSourceResponseObject, error) {
	row, err := supplyOrgGet(ctx, s, req.OrgId, req.SourceId, "getSource", s.deps.Supply.Reader.Sources)
	return server.GetSource200JSONResponse{Body: sourceView(row, s.webhookAvailable),
		Headers: server.GetSource200ResponseHeaders{ETag: supplyETag(row.SupplyMetadata)}}, err
}

func (s *strictServer) listSource(ctx context.Context, req server.ListSourceRequestObject) (server.ListSourceResponseObject, error) {
	items, next, err := supplyOrgList(ctx, s, req.OrgId, "listSource", req.Params.PageSize, req.Params.PageToken,
		s.deps.Supply.Reader.Sources, func(row ports.SourceRecord) (work.ID, server.GitHubSourceSummary) {
			return row.ID, sourceView(row, s.webhookAvailable)
		})
	return server.ListSource200JSONResponse{Items: items, NextPageToken: next}, err
}

func (s *strictServer) getSecret(ctx context.Context, req server.GetSecretRequestObject) (server.GetSecretResponseObject, error) {
	scope, err := s.secretScope(ctx, req.OrgId, req.SecretRefId)
	if err != nil {
		return nil, err
	}
	row, err := supplyGet(ctx, scope, req.SecretRefId, "getSecret", s.deps.Supply.Reader.Secrets)
	if err != nil {
		return nil, err
	}
	return server.GetSecret200JSONResponse{Body: secretView(work.ID(req.OrgId), row),
		Headers: server.GetSecret200ResponseHeaders{ETag: supplyETag(row.SupplyMetadata)}}, nil
}

func (s *strictServer) listSecrets(ctx context.Context, req server.ListSecretsRequestObject) (server.ListSecretsResponseObject, error) {
	scope, err := s.resolveSecretScope(ctx, req.OrgId, req.Params.ProjectRef, req.Params.EnvironmentRef)
	if err != nil {
		return nil, err
	}
	query := ports.SupplyQuery{Scope: scope, Action: "listSecrets"}
	items, next, err := supplyList(ctx, s.deps.Supply.CursorKey, query, req.Params.PageSize, req.Params.PageToken,
		s.deps.Supply.Reader.Secrets, func(row ports.SecretRecord) (work.ID, server.SecretRef) {
			return row.ID, secretView(work.ID(req.OrgId), row)
		})
	return server.ListSecrets200JSONResponse{Items: items, NextPageToken: next}, err
}

package rest

import (
	"context"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/ports"
)

func (s *strictServer) getTunnel(ctx context.Context, req server.GetTunnelRequestObject) (server.GetTunnelResponseObject, error) {
	scope, err := s.edgeScope(ctx, req.OrgId, server.UID{}, server.UID{})
	if err != nil {
		return nil, err
	}
	row, err := edgeGet(ctx, s.deps.Edge, scope, req.TunnelId, s.deps.Edge.Inventory.Tunnels)
	if err != nil {
		return nil, err
	}
	body, err := tunnelView(req.OrgId, row)
	return server.GetTunnel200JSONResponse{Body: body, Headers: server.GetTunnel200ResponseHeaders{
		ETag: edgeETag(body.Metadata.ResourceVersion),
	}}, err
}

func (s *strictServer) listTunnel(ctx context.Context, req server.ListTunnelRequestObject) (server.ListTunnelResponseObject, error) {
	scope, err := s.edgeScope(ctx, req.OrgId, server.UID{}, server.UID{})
	if err != nil {
		return nil, err
	}
	items, next, err := edgePage(ctx, s.deps.Edge, "listTunnel", ports.EdgeQuery{
		Scope: scope, Group: uidValue(req.Params.GroupRef),
	}, req.Params.PageSize, req.Params.PageToken, s.deps.Edge.Inventory.Tunnels, func(row ports.EdgeTunnel) (server.Tunnel, error) {
		return tunnelView(req.OrgId, row)
	})
	return server.ListTunnel200JSONResponse{Items: items, NextPageToken: next}, err
}

func tunnelView(org server.UID, row ports.EdgeTunnel) (server.Tunnel, error) {
	body := server.Tunnel{
		ApiVersion: server.CodenameExamplev1alpha1, Kind: "Tunnel", Metadata: orgEdgeMetadata(org, row.EdgeMetadata),
		Spec: server.TunnelSpec{GroupRef: server.UID(row.Group), ProviderAccountRef: server.UID(row.Account)},
		Status: &server.TunnelStatus{
			Phase: server.TunnelStatusPhase(row.Phase), Conditions: []server.Condition{},
			ConnectorCount: &row.ConnectorCount, ObservedGeneration: int(row.ObservedGeneration),
			LastCheckedAt: row.LastChecked, ProviderTunnelId: optionalUID(row.Remote),
		},
	}
	version, err := edgeVersion(body)
	body.Metadata.ResourceVersion = version
	return body, err
}

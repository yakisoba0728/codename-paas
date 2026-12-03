package rest

import (
	"context"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/ports"
)

func (s *strictServer) getRoute(ctx context.Context, req server.GetRouteRequestObject) (server.GetRouteResponseObject, error) {
	scope, err := s.edgeScope(ctx, req.OrgId, req.ProjectId, req.EnvironmentId)
	if err != nil {
		return nil, err
	}
	row, err := edgeGet(ctx, s.deps.Edge, scope, req.RouteId, s.deps.Edge.Inventory.Routes)
	if err != nil {
		return nil, err
	}
	body, err := routeView(scope, row)
	return server.GetRoute200JSONResponse{Body: body, Headers: server.GetRoute200ResponseHeaders{
		ETag: edgeETag(body.Metadata.ResourceVersion),
	}}, err
}

func (s *strictServer) listRoute(ctx context.Context, req server.ListRouteRequestObject) (server.ListRouteResponseObject, error) {
	scope, err := s.edgeScope(ctx, req.OrgId, req.ProjectId, req.EnvironmentId)
	if err != nil {
		return nil, err
	}
	params := req.Params
	items, next, err := edgePage(ctx, s.deps.Edge, "listRoute", ports.EdgeQuery{
		Scope: scope, Application: uidValue(params.ApplicationRef), Group: uidValue(params.GroupRef), Service: params.Service,
	}, params.PageSize, params.PageToken, s.deps.Edge.Inventory.Routes, func(row ports.EdgeRoute) (server.Route, error) {
		return routeView(scope, row)
	})
	return server.ListRoute200JSONResponse{Items: items, NextPageToken: next}, err
}

func routeSpec(row ports.EdgeRoute) server.RouteSpec {
	groups := make([]server.UID, 0, len(row.Groups))
	for _, group := range row.Groups {
		groups = append(groups, server.UID(group))
	}
	return server.RouteSpec{
		ApplicationRef: server.UID(row.Application), Service: row.Service, Port: row.Port, Host: row.Host,
		Exposure: server.RouteExposure{Mode: server.RouteExposureMode(row.Exposure), TunnelRef: optionalUID(row.Tunnel)},
		Dns:      server.RouteDNS{Mode: server.RouteDNSMode(row.DNS), ProviderAccountRef: optionalUID(row.Account)},
		Routing:  server.RouteRouting{Mode: server.RouteRoutingMode(row.Routing), GroupRefs: groups},
	}
}

func routeView(scope ports.TenantScope, row ports.EdgeRoute) (server.Route, error) {
	ref := scope.Ref()
	status := &server.RouteStatus{
		Phase: server.CommonPhasePending, ObservedGeneration: int(row.ObservedGeneration),
		RouteGeneration: new(int(row.Generation)), Conditions: []server.Condition{},
		LastProbeAt: row.LastProbe, CertificateExpiresAt: row.CertificateExpiry,
	}
	switch {
	case row.PendingChange != "":
		status.Phase = server.CommonPhaseProgressing
		status.PendingChange = new(server.RouteStatusPendingChange(row.PendingChange))
		status.PendingOperationRef = optionalUID(row.PendingOperation)
		if row.PendingExposure != "" {
			status.PendingExposure = &server.RouteExposure{Mode: server.RouteExposureMode(row.PendingExposure), TunnelRef: optionalUID(row.PendingTunnel)}
		}
	case row.ObservedGeneration == row.Generation:
		status.Phase = server.CommonPhaseReconciled
	}
	if row.Ownership.Value != "" {
		status.OwnershipChallenge = &server.RouteOwnershipChallenge{TxtName: "_codename-verify." + row.Host,
			TxtValue: row.Ownership.Value, ExpiresAt: row.Ownership.ExpiresAt}
	}
	if len(row.DNSRecords) > 0 {
		records := make([]server.DNSRecordObservation, 0, len(row.DNSRecords))
		for _, record := range row.DNSRecords {
			records = append(records, server.DNSRecordObservation{Phase: server.DNSRecordObservationPhase(record.Phase),
				ManagedValue: record.Managed, ObservedValue: record.Observed, ApprovedOriginAddress: record.Origin})
		}
		status.DnsRecords = &records
	}
	if row.TLS != nil {
		status.TlsTermination = new(server.RouteStatusTlsTermination(*row.TLS))
	}
	body := server.Route{
		ApiVersion: server.CodenameExamplev1alpha1, Kind: "Route", Spec: routeSpec(row), Status: status,
		Metadata: server.EnvironmentMetadata{
			Uid: server.UID(row.ID), Name: row.Name, Generation: row.Generation,
			Org: server.UID(ref.OrganizationID), Project: server.UID(ref.ProjectID), Environment: server.UID(ref.EnvironmentID),
			CreatedAt: row.CreatedAt, UpdatedAt: row.UpdatedAt,
		},
	}
	version, err := edgeVersion(body)
	body.Metadata.ResourceVersion = version
	return body, err
}

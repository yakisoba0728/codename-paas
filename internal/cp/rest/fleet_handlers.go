package rest

import (
	"context"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

func fleetServerVersion(value *server.Server) *string { return &value.Metadata.ResourceVersion }

func (s *strictServer) getServer(ctx context.Context, req server.GetServerRequestObject) (server.GetServerResponseObject, error) {
	f := s.deps.Fleet
	body, tag, err := fleetGet(ctx, f, "getServer", fleetRead{org: req.OrgId, id: work.ID(req.ServerId)},
		f.Reader.FleetServers, fleetServerView, fleetServerVersion)
	return server.GetServer200JSONResponse{Body: body, Headers: server.GetServer200ResponseHeaders{ETag: tag}}, err
}

func (s *strictServer) listServer(ctx context.Context, req server.ListServerRequestObject) (server.ListServerResponseObject, error) {
	f, p := s.deps.Fleet, req.Params
	items, next, err := fleetList(ctx, f, "listServer", fleetRead{org: req.OrgId, size: p.PageSize, token: p.PageToken, group: p.GroupRef, runtime: p.Runtime, role: p.Role},
		f.Reader.FleetServers, fleetServerView, fleetServerVersion)
	return server.ListServer200JSONResponse{Items: items, NextPageToken: next}, err
}

func fleetClusterVersion(value *server.Cluster) *string { return &value.Metadata.ResourceVersion }

func (s *strictServer) getCluster(ctx context.Context, req server.GetClusterRequestObject) (server.GetClusterResponseObject, error) {
	f := s.deps.Fleet
	body, tag, err := fleetGet(ctx, f, "getCluster", fleetRead{org: req.OrgId, id: work.ID(req.ClusterId)},
		f.Reader.FleetClusters, fleetClusterView, fleetClusterVersion)
	return server.GetCluster200JSONResponse{Body: body, Headers: server.GetCluster200ResponseHeaders{ETag: tag}}, err
}

func (s *strictServer) listCluster(ctx context.Context, req server.ListClusterRequestObject) (server.ListClusterResponseObject, error) {
	f, p := s.deps.Fleet, req.Params
	items, next, err := fleetList(ctx, f, "listCluster", fleetRead{org: req.OrgId, size: p.PageSize, token: p.PageToken},
		f.Reader.FleetClusters, fleetClusterView, fleetClusterVersion)
	return server.ListCluster200JSONResponse{Items: items, NextPageToken: next}, err
}

func (s *strictServer) verifyCluster(ctx context.Context, req server.VerifyClusterRequestObject) (server.VerifyClusterResponseObject, error) {
	f := s.deps.Fleet
	query, err := fleetQuery(ctx, f, "verifyCluster", fleetRead{org: req.OrgId, id: work.ID(req.ClusterId)})
	if err != nil {
		return nil, err
	}
	rows, err := f.Reader.FleetClusters(ctx, query)
	if err != nil {
		return nil, err
	}
	if len(rows) != 1 {
		return nil, errcode.RES001
	}
	if s.deps.VerifyCluster == nil {
		return nil, errcode.PLATFORM002
	}
	result, err := s.deps.VerifyCluster(ctx, Principal(ctx), req)
	return server.VerifyCluster200JSONResponse(result), err
}

func fleetTargetVersion(value *server.Target) *string { return &value.Metadata.ResourceVersion }

func (s *strictServer) getTarget(ctx context.Context, req server.GetTargetRequestObject) (server.GetTargetResponseObject, error) {
	f := s.deps.Fleet
	body, tag, err := fleetGet(ctx, f, "getTarget", fleetRead{org: req.OrgId, id: work.ID(req.TargetId)},
		f.Reader.FleetTargets, fleetTargetView, fleetTargetVersion)
	return server.GetTarget200JSONResponse{Body: body, Headers: server.GetTarget200ResponseHeaders{ETag: tag}}, err
}

func (s *strictServer) listTarget(ctx context.Context, req server.ListTargetRequestObject) (server.ListTargetResponseObject, error) {
	f, p := s.deps.Fleet, req.Params
	items, next, err := fleetList(ctx, f, "listTarget", fleetRead{org: req.OrgId, size: p.PageSize, token: p.PageToken, runtime: p.Runtime},
		f.Reader.FleetTargets, fleetTargetView, fleetTargetVersion)
	return server.ListTarget200JSONResponse{Items: items, NextPageToken: next}, err
}

func fleetAgentVersion(value *server.Agent) *string { return &value.Metadata.ResourceVersion }

func (s *strictServer) getAgent(ctx context.Context, req server.GetAgentRequestObject) (server.GetAgentResponseObject, error) {
	f := s.deps.Fleet
	body, tag, err := fleetGet(ctx, f, "getAgent", fleetRead{org: req.OrgId, id: work.ID(req.AgentId)},
		f.Reader.FleetAgents, fleetAgentView, fleetAgentVersion)
	return server.GetAgent200JSONResponse{Body: body, Headers: server.GetAgent200ResponseHeaders{ETag: tag}}, err
}

func (s *strictServer) listAgent(ctx context.Context, req server.ListAgentRequestObject) (server.ListAgentResponseObject, error) {
	f, p := s.deps.Fleet, req.Params
	items, next, err := fleetList(ctx, f, "listAgent", fleetRead{org: req.OrgId, size: p.PageSize, token: p.PageToken, target: p.TargetRef},
		f.Reader.FleetAgents, fleetAgentView, fleetAgentVersion)
	return server.ListAgent200JSONResponse{Items: items, NextPageToken: next}, err
}

func fleetAssignmentVersion(value *server.Assignment) *string { return &value.Metadata.ResourceVersion }

func (s *strictServer) getAssignment(ctx context.Context, req server.GetAssignmentRequestObject) (server.GetAssignmentResponseObject, error) {
	f := s.deps.Fleet
	body, tag, err := fleetGet(ctx, f, "getAssignment", fleetRead{org: req.OrgId, project: req.ProjectId, environment: req.EnvironmentId, id: work.ID(req.AssignmentId)},
		f.Reader.FleetAssignments, fleetAssignmentView, fleetAssignmentVersion)
	return server.GetAssignment200JSONResponse{Body: body, Headers: server.GetAssignment200ResponseHeaders{ETag: tag}}, err
}

func (s *strictServer) listAssignment(ctx context.Context, req server.ListAssignmentRequestObject) (server.ListAssignmentResponseObject, error) {
	f, p := s.deps.Fleet, req.Params
	items, next, err := fleetList(ctx, f, "listAssignment", fleetRead{org: req.OrgId, project: req.ProjectId, environment: req.EnvironmentId, size: p.PageSize, token: p.PageToken, group: p.GroupRef, target: p.TargetRef},
		f.Reader.FleetAssignments, fleetAssignmentView, fleetAssignmentVersion)
	return server.ListAssignment200JSONResponse{Items: items, NextPageToken: next}, err
}

func fleetPlacementGroupVersion(value *server.PlacementGroup) *string {
	return &value.Metadata.ResourceVersion
}

func (s *strictServer) getPlacementGroup(ctx context.Context, req server.GetPlacementGroupRequestObject) (server.GetPlacementGroupResponseObject, error) {
	f := s.deps.Fleet
	body, tag, err := fleetGet(ctx, f, "getPlacementGroup", fleetRead{org: req.OrgId, id: work.ID(req.PlacementGroupId)},
		f.Reader.FleetGroups, fleetGroupView, fleetPlacementGroupVersion)
	return server.GetPlacementGroup200JSONResponse{Body: body, Headers: server.GetPlacementGroup200ResponseHeaders{ETag: tag}}, err
}

func (s *strictServer) listPlacementGroup(ctx context.Context, req server.ListPlacementGroupRequestObject) (server.ListPlacementGroupResponseObject, error) {
	f, p := s.deps.Fleet, req.Params
	items, next, err := fleetList(ctx, f, "listPlacementGroup", fleetRead{org: req.OrgId, size: p.PageSize, token: p.PageToken, runtime: p.Runtime},
		f.Reader.FleetGroups, fleetGroupView, fleetPlacementGroupVersion)
	return server.ListPlacementGroup200JSONResponse{Items: items, NextPageToken: next}, err
}

func (s *strictServer) getEnrollment(ctx context.Context, req server.GetEnrollmentRequestObject) (server.GetEnrollmentResponseObject, error) {
	f := s.deps.Fleet
	body, tag, err := fleetGet(ctx, f, "getEnrollment", fleetRead{org: req.OrgId, id: work.ID(req.EnrollmentId)},
		f.Reader.FleetEnrollments, fleetEnrollmentView, nil)
	return server.GetEnrollment200JSONResponse{Body: body, Headers: server.GetEnrollment200ResponseHeaders{ETag: tag}}, err
}

func (s *strictServer) listEnrollment(ctx context.Context, req server.ListEnrollmentRequestObject) (server.ListEnrollmentResponseObject, error) {
	f, p := s.deps.Fleet, req.Params
	items, next, err := fleetList(ctx, f, "listEnrollment", fleetRead{org: req.OrgId, size: p.PageSize, token: p.PageToken},
		f.Reader.FleetEnrollments, fleetEnrollmentView, nil)
	return server.ListEnrollment200JSONResponse{Items: items, NextPageToken: next}, err
}

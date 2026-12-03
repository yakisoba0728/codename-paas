package rest

import (
	"context"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func (s *strictServer) explainPlacement(ctx context.Context, req server.ExplainPlacementRequestObject) (server.ExplainPlacementResponseObject, error) {
	f := s.deps.Fleet
	scope, err := f.scope(ctx, req.OrgId, req.ProjectId, req.EnvironmentId)
	if err != nil {
		return nil, err
	}
	body := req.Body
	query := ports.PlacementExplainQuery{Scope: scope, Application: work.ID(body.ApplicationRef), Group: work.ID(body.GroupRef),
		Service: body.Service, Replicas: body.Replicas}
	if query.Application == (work.ID{}) || query.Group == (work.ID{}) {
		return nil, errcode.REQ006
	}
	if err := f.authorizeRead(ctx, "explainPlacement", scope, query.Application); err != nil {
		return nil, err
	}
	if scheduling := body.Scheduling; scheduling != nil {
		query.Server = uidValue(scheduling.ServerRef)
		if scheduling.ServerRef != nil && query.Server == (work.ID{}) {
			return nil, errcode.RES001
		}
		if scheduling.Require != nil {
			query.Labels = *scheduling.Require
		}
	}
	query.HasResourceRequest = body.Resources != nil && (body.Resources.Cpu != nil || body.Resources.Memory != nil)
	explanation, err := f.Placement.ExplainFleetPlacement(ctx, query)
	if err != nil {
		return nil, err
	}
	return fleetPlacementResponse(body, explanation), nil
}

func fleetPlacementResponse(body *server.PlacementExplain, explanation ports.FleetPlacementExplanation) server.ExplainPlacement200JSONResponse {
	result := server.ExplainPlacement200JSONResponse{
		Desired: body.Replicas, Available: explanation.Available, BasisGeneration: explanation.BasisGeneration,
		Runtime: server.PlacementExplanationRuntime(explanation.Runtime), Decision: server.PlacementExplanationDecision(explanation.Decision),
		Candidates: make([]server.PlacementCandidate, 0, len(explanation.Candidates)),
	}
	for _, row := range explanation.Candidates {
		result.Candidates = append(result.Candidates, server.PlacementCandidate{
			TargetRef: server.UID(row.Target), Eligible: row.Eligible, Reasons: row.Reasons, Reservation: body.Resources,
		})
	}
	switch explanation.Decision {
	case "decided":
		slots := make([]server.PlacementSlotExplanation, 0, len(explanation.Slots))
		for _, row := range explanation.Slots {
			slot := server.PlacementSlotExplanation{Slot: row.Slot, Order: row.Order, TargetRef: server.UID(row.Target),
				Action: server.PlacementSlotExplanationAction(row.Action)}
			if row.Action == "move" {
				slot.FromTargetRef = optionalUID(row.From)
			}
			slots = append(slots, slot)
		}
		result.Slots = &slots
	case "delegated":
		result.Delegation = &server.PlacementDelegation{Constraints: map[string]string{}, EligibleNodeCount: explanation.EligibleNodeCount}
		if explanation.Nodes != nil {
			nodes := make([]server.PlacementNodeDecision, 0, len(explanation.Nodes))
			for _, node := range explanation.Nodes {
				nodes = append(nodes, server.PlacementNodeDecision{Name: node.Name, TargetRef: server.UID(node.Target),
					Eligible: node.Eligible, Reasons: node.Reasons})
			}
			result.Delegation.Nodes = &nodes
		}
		if body.Scheduling != nil && body.Scheduling.Require != nil {
			result.Delegation.Constraints = *body.Scheduling.Require
		}
	case "unsupported":
		result.UnsupportedReason = new(explanation.UnsupportedReason)
	}
	return result
}

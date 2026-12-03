package rest

import (
	"context"
	"math"
	"strconv"
	"strings"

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
	if err := placementConstraints(body, &query); err != nil {
		return nil, err
	}
	rows, err := f.Placement.ExplainFleetPlacement(ctx, query)
	if err != nil {
		return nil, err
	}
	result := server.ExplainPlacement200JSONResponse{Desired: query.Replicas, Candidates: make([]server.PlacementCandidate, 0, len(rows))}
	for _, row := range rows {
		candidate := server.PlacementCandidate{TargetRef: server.UID(row.Target), Eligible: len(row.Reasons) == 0, Reasons: row.Reasons}
		if candidate.Eligible {
			result.Available++
		}
		result.Candidates = append(result.Candidates, candidate)
	}
	return result, nil
}

func placementConstraints(body *server.PlacementExplain, query *ports.PlacementExplainQuery) error {
	if scheduling := body.Scheduling; scheduling != nil {
		query.Server = uidValue(scheduling.ServerRef)
		if scheduling.Require != nil {
			query.Labels = *scheduling.Require
		}
	}
	if body.Resources == nil {
		return nil
	}
	var err error
	query.CPUMillis, err = fleetQuantity(body.Resources.Cpu, "m", 1000)
	if err != nil {
		return err
	}
	memory := body.Resources.Memory
	if memory != nil {
		for i, unit := range []string{"Ki", "Mi", "Gi"} {
			if strings.HasSuffix(*memory, unit) {
				query.MemoryBytes, err = fleetQuantity(memory, unit, 1<<uint(10*(i+1)))
				return err
			}
		}
	}
	query.MemoryBytes, err = fleetQuantity(memory, "", 1)
	return err
}

func fleetQuantity(raw *string, suffix string, factor uint64) (uint64, error) {
	if raw == nil {
		return 0, nil
	}
	value := *raw
	if suffix != "" {
		if trimmed, ok := strings.CutSuffix(value, suffix); ok {
			value = trimmed
			if suffix == "m" {
				factor = 1
			}
		}
	}
	number, err := strconv.ParseUint(value, 10, 64)
	if err != nil || number > math.MaxInt64/factor {
		return 0, errcode.REQ006
	}
	return number * factor, nil
}

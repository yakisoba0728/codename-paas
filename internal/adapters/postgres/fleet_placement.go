package postgres

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/codename-dev/codename/internal/domain/inventory"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/jackc/pgx/v5"
)

func (store *Store) ExplainFleetPlacement(ctx context.Context, query ports.PlacementExplainQuery) (ports.FleetPlacementExplanation, error) {
	var result ports.FleetPlacementExplanation
	if store.role != API || query.Scope.Kind() != work.ScopeEnvironment {
		return result, ErrTenantScope
	}
	err := store.inScopedTx(ctx, query.Scope, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead}, false,
		func(ctx context.Context, transaction ports.TenantTx) error {
			var err error
			result, err = transaction.(*tenantTx).explainFleetPlacement(ctx, query)
			return err
		})
	return result, err
}

func (tx *tenantTx) explainFleetPlacement(ctx context.Context, query ports.PlacementExplainQuery) (ports.FleetPlacementExplanation, error) {
	ref := query.Scope.Ref()
	var result ports.FleetPlacementExplanation
	placement, err := tx.queries.ReadFleetPlacementContext(ctx, sqlgen.ReadFleetPlacementContextParams{
		OrgID: tx.org(), ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID),
		GroupID: postgresID(query.Group), ApplicationID: postgresID(query.Application), ServiceName: query.Service,
	})
	if err != nil {
		return result, fleetLookupError(err)
	}
	result.Runtime, result.BasisGeneration = string(placement.Runtime), placement.BasisGeneration
	rows, err := tx.queries.ReadFleetPlacementCandidates(ctx, sqlgen.ReadFleetPlacementCandidatesParams{
		OrgID: tx.org(), EnvironmentID: postgresID(ref.EnvironmentID), GroupID: placement.GroupID,
	})
	if err != nil {
		return result, databaseError("could not read eligible placement targets", err)
	}
	if len(rows) > 100 {
		return result, errcode.RUN002
	}
	result.Candidates = make([]ports.FleetPlacementCandidate, 0, len(rows))
	for _, row := range rows {
		result.Candidates = append(result.Candidates, explainFleetTarget(query, placement, row))
	}
	switch placement.Runtime {
	case sqlgen.RuntimeKindDocker:
		result.Decision = "decided"
		assigned, err := tx.queries.ReadFleetPlacementSlots(ctx, sqlgen.ReadFleetPlacementSlotsParams{OrgID: tx.org(), PlacementID: placement.PlacementID})
		if err != nil {
			return result, databaseError("could not read current placement slots", err)
		}
		result.Slots, result.Available = explainDockerSlots(query.Replicas, result.Candidates, assigned)
	case sqlgen.RuntimeKindKubernetes:
		result.Decision = "delegated"
		if query.Server != (work.ID{}) || len(placement.VolumeServers) > 0 {
			result.Decision, result.UnsupportedReason = "unsupported", "unsupported-cluster-constraints"
		}
	default:
		result.Decision, result.UnsupportedReason = "unsupported", "unsupported-runtime"
	}
	return result, nil
}

func explainDockerSlots(replicas int, candidates []ports.FleetPlacementCandidate,
	assigned []sqlgen.ReadFleetPlacementSlotsRow) ([]ports.FleetPlacementSlot, int) {
	eligible := make(map[work.ID]ports.FleetPlacementCandidate, len(candidates))
	for _, candidate := range candidates {
		if candidate.Eligible {
			eligible[candidate.Target] = candidate
		}
	}
	available := len(eligible)
	current := make(map[int]sqlgen.ReadFleetPlacementSlotsRow, len(assigned))
	slots := make([]ports.FleetPlacementSlot, replicas)
	for _, row := range assigned {
		slot := int(row.Slot)
		current[slot] = row
		if _, ok := eligible[row.TargetID.Bytes]; !ok || slot < 1 || slot > replicas {
			continue
		}
		action := "keep"
		if row.NeedsReplacement {
			action = "replace"
		}
		slots[slot-1] = ports.FleetPlacementSlot{Slot: slot, Target: row.TargetID.Bytes, Action: action}
		delete(eligible, row.TargetID.Bytes)
	}
	remaining := make([]ports.FleetPlacementCandidate, 0, len(eligible))
	for _, candidate := range eligible {
		remaining = append(remaining, candidate)
	}
	slices.SortFunc(remaining, func(a, b ports.FleetPlacementCandidate) int {
		return slices.Compare(a.Server[:], b.Server[:])
	})
	for i, slot := range slots {
		if slot.Action != "" || len(remaining) == 0 {
			continue
		}
		target := remaining[0].Target
		remaining = remaining[1:]
		next := ports.FleetPlacementSlot{Slot: i + 1, Target: target, Action: "create"}
		if previous, ok := current[i+1]; ok {
			next.Action, next.From = "move", previous.TargetID.Bytes
		}
		slots[i] = next
	}
	result := make([]ports.FleetPlacementSlot, 0, replicas)
	for _, slot := range slots {
		if slot.Action != "" {
			slot.Order = len(result) + 1
			result = append(result, slot)
		}
	}
	return result, available
}

func explainFleetTarget(query ports.PlacementExplainQuery, placement sqlgen.ReadFleetPlacementContextRow,
	row sqlgen.ReadFleetPlacementCandidatesRow) ports.FleetPlacementCandidate {
	reasons := make([]string, 0)
	if !row.Connected {
		reasons = append(reasons, "agent-unavailable")
	}
	switch placement.Runtime {
	case sqlgen.RuntimeKindDocker:
		reasons = append(reasons, explainFleetServer(query, placement, row)...)
	case sqlgen.RuntimeKindKubernetes:
		if !fleetRuntimeVerified(row.Capabilities, work.RuntimeKubernetes) {
			reasons = append(reasons, "runtime-unverified")
		}
		if !row.ClusterVerified {
			reasons = append(reasons, "cluster-unverified")
		}
		if query.Server != (work.ID{}) || len(placement.VolumeServers) > 0 {
			reasons = append(reasons, "unsupported-cluster-constraints")
		}
	}
	eligible := len(reasons) == 0
	if query.HasResourceRequest {
		reasons = append(reasons, "capacity-unverified")
	}
	return ports.FleetPlacementCandidate{Target: row.ID.Bytes, Server: row.ServerID.Bytes, Eligible: eligible, Reasons: reasons}
}

func explainFleetServer(query ports.PlacementExplainQuery, placement sqlgen.ReadFleetPlacementContextRow,
	row sqlgen.ReadFleetPlacementCandidatesRow) []string {
	var reasons []string
	if !row.WorkloadRole {
		reasons = append(reasons, "workload-role-missing")
	}
	if row.IsolationDegraded.Bool || row.DecommissionedAt.Valid {
		reasons = append(reasons, "host-unavailable")
	}
	if !fleetRuntimeVerified(row.Capabilities, work.RuntimeDocker) {
		reasons = append(reasons, "runtime-unverified")
	}
	server := work.ID(row.ServerID.Bytes)
	if (query.Server != (work.ID{}) && server != query.Server) ||
		(placement.ServerPin.Valid && server != placement.ServerPin.Bytes) {
		reasons = append(reasons, "server-pin-mismatch")
	}
	for _, volume := range placement.VolumeServers {
		if server != volume.Bytes {
			reasons = append(reasons, "volume-pin-mismatch")
			break
		}
	}
	if query.Replicas > 1 && (placement.Availability != "replicated" || len(placement.VolumeServers) != 0 ||
		query.Server != (work.ID{}) || placement.ServerPin.Valid) {
		reasons = append(reasons, "replica-constraint")
	}
	if len(query.Labels) != 0 {
		var labels map[string]string
		if json.Unmarshal(row.Labels, &labels) != nil || !fleetLabelsMatch(labels, query.Labels) {
			reasons = append(reasons, "labels-mismatch")
		}
	}
	return reasons
}

func fleetLabelsMatch(labels, want map[string]string) bool {
	for key, value := range want {
		if label, ok := labels[key]; !ok || label != value {
			return false
		}
	}
	return true
}

func fleetRuntimeVerified(raw []byte, kind work.RuntimeKind) bool {
	target := inventory.Target{Ref: runtime.TargetRef{Kind: kind}}
	return json.Unmarshal(raw, &target.Capabilities) == nil && target.SupportsDeployment()
}

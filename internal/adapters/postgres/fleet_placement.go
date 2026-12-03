package postgres

import (
	"context"
	"encoding/json"

	"github.com/codename-dev/codename/internal/domain/inventory"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

func (store *Store) ExplainFleetPlacement(ctx context.Context, query ports.PlacementExplainQuery) ([]ports.FleetPlacementCandidate, error) {
	if store.role != API || query.Scope.Kind() != work.ScopeEnvironment {
		return nil, ErrTenantScope
	}
	ref := query.Scope.Ref()
	var result []ports.FleetPlacementCandidate
	err := store.InTenantTx(ctx, query.Scope, ports.ReadOnly, func(ctx context.Context, transaction ports.TenantTx) error {
		tx := transaction.(*tenantTx)
		placement, err := tx.queries.ReadFleetPlacementContext(ctx, sqlgen.ReadFleetPlacementContextParams{
			OrgID: tx.org(), ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID),
			GroupID: postgresID(query.Group), ApplicationID: postgresID(query.Application), ServiceName: query.Service,
		})
		if err != nil {
			return fleetLookupError(err)
		}
		rows, err := tx.queries.ReadFleetPlacementCandidates(ctx, sqlgen.ReadFleetPlacementCandidatesParams{
			OrgID: tx.org(), EnvironmentID: postgresID(ref.EnvironmentID), GroupID: placement.GroupID,
		})
		if err != nil {
			return databaseError("could not read eligible placement targets", err)
		}
		if len(rows) > 100 {
			return errcode.RUN002
		}
		result = make([]ports.FleetPlacementCandidate, 0, len(rows))
		for _, row := range rows {
			result = append(result, explainFleetTarget(query, placement, row))
		}
		return nil
	})
	return result, err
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
		if query.Server != (work.ID{}) || len(query.Labels) != 0 || len(placement.VolumeServers) > 0 {
			reasons = append(reasons, "unsupported-cluster-constraints")
		}
	}
	if query.CPUMillis > 0 || query.MemoryBytes > 0 {
		reasons = append(reasons, "capacity-unverified")
	}
	return ports.FleetPlacementCandidate{Target: row.ID.Bytes, Reasons: reasons}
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

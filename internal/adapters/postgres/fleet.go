package postgres

import (
	"context"
	"errors"
	"time"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

var _ ports.FleetReader = (*Store)(nil)

func fleetRows[R, T any](ctx context.Context, store *Store, query ports.FleetQuery,
	fetch func(*tenantTx) ([]R, error), convert func(R) T) ([]T, error) {
	if store.role != API || query.Scope.Kind() != scopeKind(query.Scope.Ref()) || query.Limit < 1 || query.Limit > 101 {
		return nil, ErrTenantScope
	}
	var result []T
	err := store.InTenantTx(ctx, query.Scope, ports.ReadOnly, func(_ context.Context, tx ports.TenantTx) error {
		rows, err := fetch(tx.(*tenantTx))
		if err != nil {
			return databaseError("could not read scoped fleet inventory", err)
		}
		result = make([]T, 0, len(rows))
		for _, row := range rows {
			result = append(result, convert(row))
		}
		return nil
	})
	return result, err
}

func fleetTime(ts pgtype.Timestamptz) *time.Time {
	if !ts.Valid {
		return nil
	}
	return new(ts.Time)
}

func fleetRuntime(value string) sqlgen.NullRuntimeKind {
	return sqlgen.NullRuntimeKind{RuntimeKind: sqlgen.RuntimeKind(value), Valid: value != ""}
}

func fleetObject(id pgtype.UUID, name string, generation int64, created, updated pgtype.Timestamptz) ports.FleetObject {
	if name == "" {
		name = work.ID(id.Bytes).String()
	}
	return ports.FleetObject{ID: id.Bytes, Name: name, Generation: generation, Created: fleetTime(created), Updated: fleetTime(updated)}
}

func (store *Store) FleetServers(ctx context.Context, query ports.FleetQuery) ([]ports.FleetServer, error) {
	return fleetRows(ctx, store, query, func(tx *tenantTx) ([]sqlgen.ReadFleetServersRow, error) {
		return tx.queries.ReadFleetServers(ctx, sqlgen.ReadFleetServersParams{
			OrgID: tx.org(), ID: postgresID(query.ID), AfterID: postgresID(query.After), PageLimit: query.Limit,
			GroupID: postgresID(query.Group), Runtime: fleetRuntime(query.Runtime),
			Role: sqlgen.NullAgentRole{AgentRole: sqlgen.AgentRole(query.Role), Valid: query.Role != ""},
		})
	}, func(row sqlgen.ReadFleetServersRow) ports.FleetServer {
		return ports.FleetServer{FleetObject: fleetObject(row.ID, row.Name, row.Generation, row.CreatedAt, row.UpdatedAt),
			Roles: row.Roles, Network: row.NetworkProvider, PrivateAddress: row.PrivateAddress, Labels: row.Labels,
			IsolationDegraded: row.IsolationDegraded, OpenTailnetAccepted: row.OpenTailnetAccepted, LastSeen: fleetTime(row.LastSeenAt), Decommissioned: fleetTime(row.DecommissionedAt)}
	})
}

func (store *Store) FleetClusters(ctx context.Context, query ports.FleetQuery) ([]ports.FleetCluster, error) {
	return fleetRows(ctx, store, query, func(tx *tenantTx) ([]sqlgen.ReadFleetClustersRow, error) {
		return tx.queries.ReadFleetClusters(ctx, sqlgen.ReadFleetClustersParams{
			OrgID: tx.org(), ID: postgresID(query.ID), AfterID: postgresID(query.After), PageLimit: query.Limit,
		})
	}, func(row sqlgen.ReadFleetClustersRow) ports.FleetCluster {
		return ports.FleetCluster{FleetObject: fleetObject(row.ID, row.Name, row.Generation, row.CreatedAt, row.UpdatedAt),
			Distribution: row.Distribution, Capabilities: row.Capabilities, Verified: row.Verified}
	})
}

func (store *Store) FleetTargets(ctx context.Context, query ports.FleetQuery) ([]ports.FleetTarget, error) {
	return fleetRows(ctx, store, query, func(tx *tenantTx) ([]sqlgen.ReadFleetTargetsRow, error) {
		return tx.queries.ReadFleetTargets(ctx, sqlgen.ReadFleetTargetsParams{
			OrgID: tx.org(), ID: postgresID(query.ID), AfterID: postgresID(query.After), PageLimit: query.Limit, Runtime: fleetRuntime(query.Runtime),
		})
	}, func(row sqlgen.ReadFleetTargetsRow) ports.FleetTarget {
		return ports.FleetTarget{FleetObject: fleetObject(row.ID, row.TargetName, row.Generation, row.CreatedAt, row.UpdatedAt),
			FleetTargetRef: ports.FleetTargetRef{Server: row.ServerID.Bytes, Cluster: row.ClusterID.Bytes},
			Runtime:        string(row.Runtime), Capabilities: row.Capabilities}
	})
}

func (store *Store) FleetAgents(ctx context.Context, query ports.FleetQuery) ([]ports.FleetAgent, error) {
	return fleetRows(ctx, store, query, func(tx *tenantTx) ([]sqlgen.ReadFleetAgentsRow, error) {
		return tx.queries.ReadFleetAgents(ctx, sqlgen.ReadFleetAgentsParams{
			OrgID: tx.org(), ID: postgresID(query.ID), AfterID: postgresID(query.After), PageLimit: query.Limit,
			TargetID: postgresID(query.Target), Role: sqlgen.NullAgentRole{AgentRole: sqlgen.AgentRole(query.Role), Valid: query.Role != ""},
		})
	}, func(row sqlgen.ReadFleetAgentsRow) ports.FleetAgent {
		return ports.FleetAgent{FleetObject: fleetObject(row.ID, "", row.Generation, row.ApprovedAt, row.LastSeenAt),
			Target: ports.FleetTargetRef{Server: row.ServerID.Bytes, Cluster: row.ClusterID.Bytes}, Fingerprint: work.Digest(row.Fingerprint),
			Approved: fleetTime(row.ApprovedAt), LastSeen: fleetTime(row.LastSeenAt), Revoked: fleetTime(row.RevokedAt), Expiry: fleetTime(row.CertificateExpiresAt)}
	})
}

func (store *Store) FleetAssignments(ctx context.Context, query ports.FleetQuery) ([]ports.FleetAssignment, error) {
	ref := query.Scope.Ref()
	return fleetRows(ctx, store, query, func(tx *tenantTx) ([]sqlgen.ReadFleetAssignmentsRow, error) {
		return tx.queries.ReadFleetAssignments(ctx, sqlgen.ReadFleetAssignmentsParams{
			OrgID: tx.org(), ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID),
			ID: postgresID(query.ID), AfterID: postgresID(query.After), PageLimit: query.Limit,
			GroupID: postgresID(query.Group), TargetID: postgresID(query.Target),
		})
	}, func(row sqlgen.ReadFleetAssignmentsRow) ports.FleetAssignment {
		return ports.FleetAssignment{FleetObject: fleetObject(row.ID, "", row.Generation, row.CreatedAt, row.ObservedAt),
			Placement: row.PlacementID.Bytes, Server: row.ServerID.Bytes, Slot: int(row.Slot), CPUMillis: row.CpuMillicores,
			MemoryBytes: row.MemoryBytes, Observed: fleetTime(row.ObservedAt), Retired: fleetTime(row.RetiredAt)}
	})
}

func (store *Store) FleetGroups(ctx context.Context, query ports.FleetQuery) ([]ports.FleetGroup, error) {
	return fleetRows(ctx, store, query, func(tx *tenantTx) ([]sqlgen.ReadFleetGroupsRow, error) {
		return tx.queries.ReadFleetGroups(ctx, sqlgen.ReadFleetGroupsParams{
			OrgID: tx.org(), ID: postgresID(query.ID), AfterID: postgresID(query.After), PageLimit: query.Limit, Runtime: fleetRuntime(query.Runtime),
		})
	}, func(row sqlgen.ReadFleetGroupsRow) ports.FleetGroup {
		members := make([]work.ID, 0, len(row.Members))
		for _, member := range row.Members {
			members = append(members, member.Bytes)
		}
		return ports.FleetGroup{FleetObject: fleetObject(row.ID, row.Name, row.Generation, row.CreatedAt, row.UpdatedAt),
			Runtime: string(row.Runtime), Region: row.Region, Edge: row.EdgeServerID.Bytes, Members: members}
	})
}

func fleetEnrollment(row sqlgen.ReadFleetEnrollmentsRow) ports.FleetEnrollment {
	return ports.FleetEnrollment{FleetObject: fleetObject(row.ID, "", row.Generation, pgtype.Timestamptz{}, pgtype.Timestamptz{}),
		Target:      ports.FleetTargetRef{Server: row.ServerID.Bytes, Cluster: row.ClusterID.Bytes},
		Fingerprint: work.Digest(row.Fingerprint), Phase: row.Phase, Expires: row.ExpiresAt.Time}
}

func (store *Store) FleetEnrollments(ctx context.Context, query ports.FleetQuery) ([]ports.FleetEnrollment, error) {
	return fleetRows(ctx, store, query, func(tx *tenantTx) ([]sqlgen.ReadFleetEnrollmentsRow, error) {
		return tx.queries.ReadFleetEnrollments(ctx, sqlgen.ReadFleetEnrollmentsParams{
			OrgID: tx.org(), ID: postgresID(query.ID), AfterID: postgresID(query.After), PageLimit: query.Limit,
		})
	}, fleetEnrollment)
}

func (store *Store) FleetPolicyGeneration(ctx context.Context, scope ports.TenantScope) (work.Generation, error) {
	if scope.Ref().EnvironmentID != (work.ID{}) {
		return store.ReleasePolicyGeneration(ctx, scope)
	}
	var generation work.Generation
	err := store.InTenantTx(ctx, scope, ports.ReadOnly, func(ctx context.Context, tx ports.TenantTx) error {
		value, err := tx.(*tenantTx).queries.FleetOrganizationPolicy(ctx, sqlgen.FleetOrganizationPolicyParams{
			ID: postgresID(scope.Ref().OrganizationID), InstallationID: postgresID(scope.Ref().InstallationID),
		})
		if err != nil {
			return fleetLookupError(err)
		}
		generation = work.Generation(unsignedCounter(value))
		return nil
	})
	return generation, err
}

func fleetLookupError(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return errcode.RES001
	}
	return lookupError(err)
}

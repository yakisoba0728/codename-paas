package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/codename-dev/codename/internal/domain/policy"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/clock"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

var _ ports.EdgeInventory = (*PlanStore)(nil)

// Read with the same membership and token locks as the plan evaluator.
func (s *PlanStore) readEdge(ctx context.Context, scope ports.TenantScope, action model.Action, target ports.ID,
	read func(context.Context, *tenantTx) error) error {
	resource := ports.ScopedResource{Scope: scope.Ref()}
	resource.Resource.ID = target
	return s.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		rows, err := s.InTenant(tx)
		if err != nil {
			return err
		}
		r := rows.(*planRows)
		access, _, err := r.access(ctx, scope.Subject(), resource)
		if errors.Is(err, ErrNotFound) {
			return errcode.RES001
		}
		if err != nil {
			return err
		}
		_, err = policy.Evaluate(access, scope.Subject(), action, resource,
			ports.PolicySnapshot{Generation: access.Generation, Risk: model.RiskRead}, false)
		if err != nil {
			return err
		}
		return read(ctx, r.tenantTx)
	})
}

func edgeList[T any](ctx context.Context, s *PlanStore, query ports.EdgeQuery, list, get model.Action,
	read func(context.Context, *tenantTx) ([]T, error)) (result []T, err error) {
	action := list
	if query.ID != (ports.ID{}) {
		action = get
	}
	if query.Limit < 1 || query.Limit > 101 || query.AsOf.IsZero() {
		return nil, errcode.REQ001
	}
	target := query.ID
	if query.Application != (ports.ID{}) {
		target = query.Application
	}
	err = s.readEdge(ctx, query.Scope, action, target, func(ctx context.Context, tx *tenantTx) error {
		var err error
		result, err = read(ctx, tx)
		return err
	})
	return result, err
}

func edgeMetadata(id pgtype.UUID, name string, generation int64, created, updated pgtype.Timestamptz) ports.EdgeMetadata {
	return ports.EdgeMetadata{ID: id.Bytes, Name: name, Generation: generation, CreatedAt: created.Time, UpdatedAt: updated.Time}
}

func edgeTime(t pgtype.Timestamptz) *time.Time {
	if !t.Valid {
		return nil
	}
	return &t.Time
}

func (s *PlanStore) Routes(ctx context.Context, query ports.EdgeQuery) ([]ports.EdgeRoute, error) {
	return edgeList(ctx, s, query, "listRoute", "getRoute", func(ctx context.Context, tx *tenantTx) ([]ports.EdgeRoute, error) {
		ref := query.Scope.Ref()
		service := pgtype.Text{}
		if query.Service != nil {
			service = pgtype.Text{String: *query.Service, Valid: true}
		}
		rows, err := tx.queries.ReadRoutes(ctx, sqlgen.ReadRoutesParams{
			OrgID: tx.org(), ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID),
			ID: postgresID(query.ID), GroupID: postgresID(query.Group), ApplicationID: postgresID(query.Application),
			Service: service, AsOf: timestamp(query.AsOf), BeforeTime: timestamp(query.BeforeTime),
			BeforeID: postgresID(query.Before), PageLimit: query.Limit,
		})
		if err != nil {
			return nil, databaseError("could not read scoped routes", err)
		}
		if len(rows) == 0 && query.ID != (ports.ID{}) {
			return pendingRoute(ctx, tx, query)
		}
		result := make([]ports.EdgeRoute, 0, len(rows))
		for _, row := range rows {
			groups := []ports.ID{row.SelectedGroupID.Bytes}
			for _, group := range row.OtherGroups {
				groups = append(groups, group.Bytes)
			}
			var tls *string
			if row.TlsTermination.Valid {
				tls = &row.TlsTermination.String
			}
			var dns []ports.EdgeDNSRecord
			if len(row.DnsRecords) > 0 && json.Unmarshal(row.DnsRecords, &dns) != nil {
				return nil, errcode.PLATFORM001
			}
			result = append(result, ports.EdgeRoute{
				DNSRecords:   dns,
				EdgeMetadata: edgeMetadata(row.ID, row.Name, row.RouteGeneration, row.CreatedAt, row.UpdatedAt),
				Application:  row.ApplicationID.Bytes, Service: row.Service, Host: row.RHost, Port: row.RPortName,
				Exposure: row.ExposureMode, Tunnel: row.TunnelID.Bytes, Account: row.AccountID.Bytes,
				DNS: row.DnsMode, Routing: row.RoutingMode, Groups: groups, ObservedGeneration: row.ObservedGeneration,
				TLS: tls, LastProbe: edgeTime(row.LastProbeAt), CertificateExpiry: edgeTime(row.CertificateExpiresAt),
				PendingChange: row.PendingChange.String, PendingExposure: row.PendingExposureMode.String,
				PendingOperation: row.PendingOperationID.Bytes, PendingTunnel: row.PendingTunnelID.Bytes,
			})
		}
		return result, nil
	})
}

func pendingRoute(ctx context.Context, tx *tenantTx, query ports.EdgeQuery) ([]ports.EdgeRoute, error) {
	ref := query.Scope.Ref()
	row, err := tx.queries.ReadPendingRoute(ctx, sqlgen.ReadPendingRouteParams{
		OrgID: tx.org(), ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID),
		RouteID: postgresID(query.ID), AsOf: timestamp(query.AsOf),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, databaseError("could not read the pending route", err)
	}
	var input routeChangeInput
	if err := json.Unmarshal(row.TypedInput, &input); err != nil {
		return nil, errcode.PLATFORM001
	}
	spec := input.Spec
	route := ports.EdgeRoute{
		EdgeMetadata: edgeMetadata(row.SubjectID, input.Name, 1, row.CreatedAt, timestamp(clock.Latest(row.CreatedAt.Time, row.IssuedAt.Time))),
		Application:  spec.ApplicationRef, Service: spec.Service, Host: spec.Host, Port: spec.Port, Exposure: spec.Exposure.Mode,
		DNS: spec.DNS.Mode, Routing: spec.Routing.Mode, Groups: spec.Routing.GroupRefs,
		Ownership: ports.PendingTXT{Value: row.Token, ExpiresAt: row.ExpiresAt.Time},
	}
	if spec.Exposure.TunnelRef != nil {
		route.Tunnel = *spec.Exposure.TunnelRef
	}
	return []ports.EdgeRoute{route}, nil
}

func (s *PlanStore) Tunnels(ctx context.Context, query ports.EdgeQuery) ([]ports.EdgeTunnel, error) {
	return edgeList(ctx, s, query, "listTunnel", "getTunnel", func(ctx context.Context, tx *tenantTx) ([]ports.EdgeTunnel, error) {
		rows, err := tx.queries.ReadTunnels(ctx, sqlgen.ReadTunnelsParams{
			OrgID: tx.org(), ID: postgresID(query.ID), GroupID: postgresID(query.Group),
			AsOf: timestamp(query.AsOf), BeforeTime: timestamp(query.BeforeTime),
			BeforeID: postgresID(query.Before), PageLimit: query.Limit,
		})
		if err != nil {
			return nil, databaseError("could not read scoped tunnels", err)
		}
		result := make([]ports.EdgeTunnel, 0, len(rows))
		for _, row := range rows {
			result = append(result, ports.EdgeTunnel{
				EdgeMetadata: edgeMetadata(row.ID, row.Name, row.Generation, row.CreatedAt, row.UpdatedAt),
				Group:        row.GroupID.Bytes, Account: row.AccountID.Bytes, Remote: row.RemoteID.Bytes,
				Phase: row.Phase, ObservedGeneration: row.ObservedGeneration,
				ConnectorCount: int(row.ConnectorCount), LastChecked: edgeTime(row.LastCheckedAt),
			})
		}
		return result, nil
	})
}

func (s *PlanStore) ProviderAccounts(ctx context.Context, query ports.EdgeQuery) ([]ports.EdgeProviderAccount, error) {
	return edgeList(ctx, s, query, "listProviderAccount", "getProviderAccount", func(ctx context.Context, tx *tenantTx) ([]ports.EdgeProviderAccount, error) {
		rows, err := tx.queries.ReadProviderAccounts(ctx, sqlgen.ReadProviderAccountsParams{
			OrgID: tx.org(), ID: postgresID(query.ID), AsOf: timestamp(query.AsOf), BeforeTime: timestamp(query.BeforeTime),
			BeforeID: postgresID(query.Before), PageLimit: query.Limit,
		})
		if err != nil {
			return nil, databaseError("could not read scoped provider accounts", err)
		}
		result := make([]ports.EdgeProviderAccount, 0, len(rows))
		for _, row := range rows {
			result = append(result, ports.EdgeProviderAccount{
				EdgeMetadata: edgeMetadata(row.ID, row.AName, row.AGeneration, row.CreatedAt, row.UpdatedAt),
				Type:         row.ProviderType, Account: row.ProviderAccountID, Credential: row.CredentialVersionID.Bytes,
				Zones: row.Zones, Tags: row.Tags, Verified: edgeTime(row.ScopeVerifiedAt), Checked: edgeTime(row.ScopeCheckedAt), Active: row.Active, CheckOutcome: ports.ProviderAccountOutcome(row.ScopeCheckOutcome.String),
			})
		}
		return result, nil
	})
}

func (s *PlanStore) Notifications(ctx context.Context, query ports.EdgeQuery) ([]ports.EdgeNotification, error) {
	return edgeList(ctx, s, query, "listNotification", "getNotification", func(ctx context.Context, tx *tenantTx) ([]ports.EdgeNotification, error) {
		rows, err := tx.queries.ReadNotificationChannels(ctx, sqlgen.ReadNotificationChannelsParams{
			OrgID: tx.org(), ID: postgresID(query.ID), AsOf: timestamp(query.AsOf), BeforeTime: timestamp(query.BeforeTime),
			BeforeID: postgresID(query.Before), PageLimit: query.Limit,
		})
		if err != nil {
			return nil, databaseError("could not read scoped notification channels", err)
		}
		result := make([]ports.EdgeNotification, 0, len(rows))
		for _, row := range rows {
			result = append(result, ports.EdgeNotification{
				EdgeMetadata: edgeMetadata(row.ID, row.CName, row.CGeneration, row.CreatedAt, row.CreatedAt),
				EventTypes:   row.EventTypes, LastDelivery: edgeTime(row.DeliveryAt), Outcome: row.Outcome,
			})
		}
		return result, nil
	})
}

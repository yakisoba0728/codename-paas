package postgres

import (
	"context"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

func (s *IdentityStore) ReadHistory(ctx context.Context, input ports.HistoryQuery) (result []ports.HistoryRecord, err error) {
	err = s.readOrganization(ctx, input.Scope, func(q *sqlgen.Queries) error {
		if err := checkHierarchyParent(ctx, q, input.Scope); err != nil {
			return err
		}
		switch input.Kind {
		case "audit":
			result, err = readAuditHistory(ctx, q, input)
		case "tokens":
			result, err = readTokenHistory(ctx, q, input)
		case "operations":
			result, err = readOperationHistory(ctx, q, input)
		case "events":
			result, err = readEventHistory(ctx, q, input)
		default:
			return errcode.REQ006
		}
		return databaseError("could not read scoped history", err)
	})
	return result, err
}

func readAuditHistory(ctx context.Context, q *sqlgen.Queries, input ports.HistoryQuery) ([]ports.HistoryRecord, error) {
	rows, err := q.ReadAuditHistory(ctx, sqlgen.ReadAuditHistoryParams{
		OrgID: postgresID(input.Scope.OrganizationID), ActionFilter: input.Filter,
		FromAt: timestamp(input.From), UntilAt: timestamp(input.Until), BeforeAt: timestamp(input.Before),
		BeforeID: postgresID(input.BeforeID), PageLimit: input.Limit,
	})
	result := make([]ports.HistoryRecord, 0, len(rows))
	for _, row := range rows {
		result = append(result, ports.HistoryRecord{ID: row.PublicID.Bytes, At: row.OccurredAt.Time,
			Actor: row.SubjectActor.Bytes, Request: row.RequestID.Bytes, Plan: row.PlanID.Bytes,
			Action: row.Action, Result: row.Result, Payload: row.SafeFields})
	}
	return result, err
}

func readTokenHistory(ctx context.Context, q *sqlgen.Queries, input ports.HistoryQuery) ([]ports.HistoryRecord, error) {
	rows, err := q.ReadTokenHistory(ctx, sqlgen.ReadTokenHistoryParams{
		OrgID: postgresID(input.Scope.OrganizationID), KindFilter: input.Filter, PageLimit: input.Limit,
		BeforeAt: timestamp(input.Before), BeforeID: postgresID(input.BeforeID), BeforeKind: input.BeforeKind,
	})
	result := make([]ports.HistoryRecord, 0, len(rows))
	for _, row := range rows {
		result = append(result, ports.HistoryRecord{ID: row.ID.Bytes, At: row.ExpiresAt.Time, RevokedAt: row.RevokedAt.Time,
			Kind: row.Kind, Project: row.ProjectID.Bytes, Environment: row.EnvironmentID.Bytes, Scopes: row.ScopeNames})
	}
	return result, err
}

func readOperationHistory(ctx context.Context, q *sqlgen.Queries, input ports.HistoryQuery) ([]ports.HistoryRecord, error) {
	rows, err := q.ReadOperationHistory(ctx, sqlgen.ReadOperationHistoryParams{
		OrgID: postgresID(input.Scope.OrganizationID), ProjectID: postgresID(input.Scope.ProjectID),
		EnvironmentID: postgresID(input.Scope.EnvironmentID), ApplicationID: postgresID(input.Application),
		TargetID: postgresID(input.Target), ScopeFilter: input.ScopeFilter, Phases: append([]string{}, input.Phases...),
		FromAt: timestamp(input.From), UntilAt: timestamp(input.Until), BeforeAt: timestamp(input.Before),
		BeforeID: postgresID(input.BeforeID), BeforeOrg: postgresID(input.BeforeOrg), PageLimit: input.Limit,
	})
	result := make([]ports.HistoryRecord, 0, len(rows))
	for _, row := range rows {
		ref := input.Scope
		ref.ProjectID, ref.EnvironmentID = row.ProjectID.Bytes, row.EnvironmentID.Bytes
		op := ports.ReleaseOperation{
			Subject: row.SubjectID.Bytes, SubjectKind: row.SubjectKind, Release: row.ReleaseID.Bytes, CreatedAt: row.CreatedAt.Time,
			Operation: model.Operation{ID: row.ID.Bytes, PlanID: row.PlanID.Bytes, Scope: ref, Action: model.Action(row.Action),
				Generation: 1, Status: model.PhaseChange{Phase: model.OperationPhase(row.Phase), Reason: model.OperationReason(row.Reason.String)}},
		}
		if row.FinishedAt.Valid {
			op.FinishedAt = new(row.FinishedAt.Time)
		}
		if row.FailureClass.Valid {
			op.Failure = new(row.FailureClass.String)
		}
		result = append(result, ports.HistoryRecord{ID: row.ID.Bytes, At: row.CreatedAt.Time, Operation: op})
	}
	return result, err
}

func readEventHistory(ctx context.Context, q *sqlgen.Queries, input ports.HistoryQuery) ([]ports.HistoryRecord, error) {
	rows, err := q.ReadEventHistory(ctx, sqlgen.ReadEventHistoryParams{
		OrgID: postgresID(input.Scope.OrganizationID), ProjectID: postgresID(input.Scope.ProjectID),
		EnvironmentID: postgresID(input.Scope.EnvironmentID), ApplicationID: postgresID(input.Application),
		TargetID: postgresID(input.Target), ScopeFilter: input.ScopeFilter, TypeFilter: input.Filter,
		FromAt: timestamp(input.From), UntilAt: timestamp(input.Until), BeforeAt: timestamp(input.Before),
		BeforeID: postgresID(input.BeforeID), BeforeOrg: postgresID(input.BeforeOrg), PageLimit: input.Limit,
	})
	result := make([]ports.HistoryRecord, 0, len(rows))
	for _, row := range rows {
		result = append(result, ports.HistoryRecord{ID: row.ID.Bytes, At: row.OccurredAt.Time,
			Kind: row.EventType, Source: row.Source, Payload: row.Payload})
	}
	return result, err
}

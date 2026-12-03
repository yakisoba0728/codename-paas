package postgres

import (
	"context"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

func (s *IdentityStore) MemberOrganizations(ctx context.Context, principal ports.Principal) (result []work.ID, err error) {
	if principal.Kind() != model.SubjectHuman {
		return nil, errcode.AUTH002
	}
	err = s.inTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(rows *identityRows) error {
		id := postgresID(work.ID(principal.ID()))
		if err := rows.q.BindIdentitySubject(ctx, id); err != nil {
			return lookupError(err)
		}
		orgs, err := rows.q.ListMemberOrganizations(ctx, id)
		for _, org := range orgs {
			result = append(result, org.Bytes)
		}
		return lookupError(err)
	})
	return result, err
}

func (s *IdentityStore) ReadHierarchy(ctx context.Context, input ports.HierarchyQuery) (result []ports.HierarchyRecord, err error) {
	err = s.readOrganization(ctx, input.Scope, func(q *sqlgen.Queries) error {
		if err := checkHierarchyParent(ctx, q, input.Scope); err != nil {
			return err
		}
		var err error
		result, err = readHierarchy(ctx, q, input)
		if err == nil && input.ID != (work.ID{}) && len(result) == 0 {
			return errcode.RES001
		}
		return err
	})
	return result, err
}

func (s *IdentityStore) readOrganization(ctx context.Context, scope model.ScopeRef, read func(*sqlgen.Queries) error) error {
	if scope.InstallationID != s.installation || scope.OrganizationID == (work.ID{}) {
		return errcode.RES001
	}
	return s.inTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead}, func(rows *identityRows) error {
		if err := rows.q.BindIdentityOrganization(ctx, postgresID(scope.OrganizationID)); err != nil {
			return lookupError(err)
		}
		return read(rows.q)
	})
}

func checkHierarchyParent(ctx context.Context, q *sqlgen.Queries, scope model.ScopeRef) error {
	if scope.ProjectID == (work.ID{}) {
		return nil
	}
	found, err := q.CheckHierarchyParent(ctx, sqlgen.CheckHierarchyParentParams{
		OrgID: postgresID(scope.OrganizationID), ProjectID: postgresID(scope.ProjectID), EnvironmentID: postgresID(scope.EnvironmentID),
	})
	if err == nil && !found {
		return errcode.RES001
	}
	return lookupError(err)
}

func readHierarchy(ctx context.Context, q *sqlgen.Queries, input ports.HierarchyQuery) ([]ports.HierarchyRecord, error) {
	ref := input.Scope
	org, project, env := postgresID(ref.OrganizationID), postgresID(ref.ProjectID), postgresID(ref.EnvironmentID)
	id, after := postgresID(input.ID), postgresID(input.After)
	var result []ports.HierarchyRecord
	switch input.Kind {
	case "Organization":
		row, err := q.ReadHierarchyOrganization(ctx, sqlgen.ReadHierarchyOrganizationParams{InstallationID: postgresID(ref.InstallationID), OrgID: org})
		if err != nil {
			return nil, unknownOperation(err)
		}
		return []ports.HierarchyRecord{{ID: row.ID.Bytes, Name: row.Name, Generation: row.Generation,
			Version: row.Version, CreatedAt: row.CreatedAt.Time, UpdatedAt: row.UpdatedAt.Time}}, nil
	case "Project":
		rows, err := q.ReadHierarchyProjects(ctx, sqlgen.ReadHierarchyProjectsParams{OrgID: org, ID: id, AfterID: after, PageLimit: input.Limit})
		if err != nil {
			return nil, lookupError(err)
		}
		for _, row := range rows {
			result = append(result, ports.HierarchyRecord{ID: row.ID.Bytes, Name: row.Name, Generation: row.Generation,
				Version: row.Generation, CreatedAt: row.CreatedAt.Time, UpdatedAt: row.UpdatedAt.Time})
		}
	case "Environment":
		rows, err := q.ReadHierarchyEnvironments(ctx, sqlgen.ReadHierarchyEnvironmentsParams{OrgID: org, ProjectID: project, ID: id, AfterID: after, PageLimit: input.Limit})
		if err != nil {
			return nil, lookupError(err)
		}
		for _, row := range rows {
			result = append(result, ports.HierarchyRecord{ID: row.ID.Bytes, Name: row.Name, Generation: row.Generation,
				Version: row.Version, CreatedAt: row.CreatedAt.Time, UpdatedAt: row.UpdatedAt.Time,
				Protected: row.Protected, MutableKeys: row.MutableKeys, ConfirmationRisks: row.ConfirmationRisks})
		}
	case "Application":
		rows, err := q.ReadHierarchyApplications(ctx, sqlgen.ReadHierarchyApplicationsParams{
			OrgID: org, ProjectID: project, EnvironmentID: env, ID: id, AfterID: after, PageLimit: input.Limit,
		})
		if err != nil {
			return nil, lookupError(err)
		}
		for _, row := range rows {
			result = append(result, ports.HierarchyRecord{ID: row.ID.Bytes, Name: row.Name, Generation: row.Generation,
				Version: row.Version, CreatedAt: row.CreatedAt.Time, UpdatedAt: row.UpdatedAt.Time, Spec: row.Spec, Phase: row.Phase, ObservedGeneration: row.ObservedGeneration})
		}
	default:
		return nil, errcode.REQ006
	}
	return result, nil
}

package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"iter"
	"maps"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/domain/releases"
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
			record := ports.HierarchyRecord{ID: row.ID.Bytes, Name: row.Name, Generation: row.Generation,
				Version: row.Version, CreatedAt: row.CreatedAt.Time, UpdatedAt: row.UpdatedAt.Time, Spec: row.Spec, Phase: row.Phase, ObservedGeneration: row.ObservedGeneration}
			if err := readRetainedCandidates(ctx, q, ref, &record); err != nil {
				return nil, err
			}
			result = append(result, record)
		}
	default:
		return nil, errcode.REQ006
	}
	return result, nil
}

// readRetainedCandidates reads the failed candidates an application's targets
// still keep from its latest rollout checkpoint (wave3 residual ruling R-4,
// 02 A.7 RetainedInstances).
func readRetainedCandidates(ctx context.Context, q *sqlgen.Queries, ref model.ScopeRef, record *ports.HierarchyRecord) error {
	payload, err := q.ReadRolloutCheckpoint(ctx, rolloutPosition(ref, record.ID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return databaseError("could not read rollout checkpoint", err)
	}
	var state releases.State
	if err := json.Unmarshal(payload, &state); err != nil {
		return databaseError("could not read rollout checkpoint", err)
	}
	record.Retained, record.RetainedAt = retainedCandidates(state)
	return nil
}

func retainedCandidates(state releases.State) ([]ports.RetainedInstance, time.Time) {
	var result []ports.RetainedInstance
	var at time.Time
	if state.Run != nil {
		for _, progress := range state.Run.Progress {
			if progress.ObservedAt.After(at) {
				at = progress.ObservedAt
			}
		}
	}
	for _, placement := range sortedIDs(maps.Keys(state.Placements)) {
		targets := state.Placements[placement].Targets
		for _, id := range sortedIDs(maps.Keys(targets)) {
			for _, kept := range targets[id].Retained {
				if !kept.Candidate {
					continue
				}
				item := ports.RetainedInstance{Revision: kept.ID, Operation: kept.Operation, HasOrdinal: kept.RestartOrdinal != nil}
				if item.HasOrdinal {
					item.Ordinal = *kept.RestartOrdinal
				}
				result = append(result, item)
			}
		}
	}
	return result, at
}

func sortedIDs(ids iter.Seq[work.ID]) []work.ID {
	return slices.SortedFunc(ids, func(a, b work.ID) int { return bytes.Compare(a[:], b[:]) })
}

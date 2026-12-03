package postgres

import (
	"context"
	"errors"
	"io"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

func (s *IdentityStore) CheckLogSelection(ctx context.Context, target ports.StreamTarget) error {
	return s.readOrganization(ctx, target.Scope, func(q *sqlgen.Queries) error {
		found, err := q.CheckLogSelection(ctx, sqlgen.CheckLogSelectionParams{
			OrgID: postgresID(target.Scope.OrganizationID), ProjectID: postgresID(target.Scope.ProjectID),
			EnvironmentID: postgresID(target.Scope.EnvironmentID), AppID: postgresID(target.Application),
			ReleaseID: postgresID(target.Release), ServiceFilter: target.Service, OperationID: postgresID(target.Operation),
		})
		if err == nil && !found {
			return errcode.RES001
		}
		return lookupError(err)
	})
}

func (s *IdentityStore) Bounds(ctx context.Context, filter ports.StreamFilter) (bounds ports.StreamBounds, err error) {
	target := filter.Target
	err = s.readOrganization(ctx, target.Scope, func(q *sqlgen.Queries) error {
		row, err := q.StreamBounds(ctx, sqlgen.StreamBoundsParams{
			OrgID: postgresID(target.Scope.OrganizationID), ProjectID: postgresID(target.Scope.ProjectID),
			EnvironmentID: postgresID(target.Scope.EnvironmentID), OperationID: postgresID(target.Operation),
			IncludeLogs: filter.IncludeLogs, AppID: postgresID(target.Application),
			ReleaseID: postgresID(target.Release), ServiceFilter: target.Service,
			FromAt: timestamp(filter.From), UntilAt: timestamp(filter.Until),
		})
		bounds = ports.StreamBounds{Floor: streamPosition(row.Floor), Head: streamPosition(row.Head)}
		return lookupError(err)
	})
	return bounds, err
}

func streamPosition(position int64) uint64 {
	if position <= 0 {
		return 0
	}
	return uint64(position)*2 + 1
}

func (s *IdentityStore) Next(ctx context.Context, filter ports.StreamFilter, after, through uint64) (item ports.StreamEntry, err error) {
	target := filter.Target
	err = s.readOrganization(ctx, target.Scope, func(q *sqlgen.Queries) error {
		row, err := q.ReadStreamEntry(ctx, sqlgen.ReadStreamEntryParams{
			OrgID: postgresID(target.Scope.OrganizationID), ProjectID: postgresID(target.Scope.ProjectID),
			EnvironmentID: postgresID(target.Scope.EnvironmentID), AppID: postgresID(target.Application),
			OperationID: postgresID(target.Operation), ReleaseID: postgresID(target.Release),
			ServiceFilter: target.Service, IncludeLogs: filter.IncludeLogs,
			FromAt: timestamp(filter.From), UntilAt: timestamp(filter.Until),
			MinPosition: int64(after/2 + after%2), MaxPosition: int64(through / 2),
		})
		if errors.Is(err, pgx.ErrNoRows) {
			item, err = streamIdle(ctx, q, target)
			return err
		}
		if err != nil {
			return lookupError(err)
		}
		item = streamItem(row, target, after)
		return nil
	})
	return item, err
}

func streamIdle(ctx context.Context, q *sqlgen.Queries, target ports.StreamTarget) (ports.StreamEntry, error) {
	if target.Operation == (work.ID{}) {
		return ports.StreamEntry{}, io.EOF
	}
	finished, err := q.StreamOperationFinished(ctx, sqlgen.StreamOperationFinishedParams{
		OrgID: postgresID(target.Scope.OrganizationID), OperationID: postgresID(target.Operation),
	})
	if err != nil {
		return ports.StreamEntry{}, unknownOperation(err)
	}
	if finished {
		return ports.StreamEntry{Complete: true}, nil
	}
	return ports.StreamEntry{}, io.EOF
}

func streamItem(row sqlgen.ReadStreamEntryRow, target ports.StreamTarget, after uint64) ports.StreamEntry {
	entry := ports.StreamEntry{Position: streamPosition(row.Position), Target: target, At: row.ObservedAt.Time}
	switch {
	case row.Lost:
		entry.Lost = true
	case row.Phase.Valid:
		entry.Phase = model.OperationPhase(row.Phase.OperationPhase)
	default:
		entry.Target.Operation, entry.Target.Release, entry.Target.Service = row.OperationID.Bytes, row.ReleaseID.Bytes, row.ServiceName
		if row.GapReason != "" && after < entry.Position-1 {
			entry.Position--
			entry.GapReason = row.GapReason
		} else {
			entry.Stream, entry.Text = row.StreamType, row.SafeText
		}
	}
	return entry
}

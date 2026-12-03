package postgres

import (
	"context"
	"errors"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

const ErrBuildPoolBusy leaseDelay = "all approved build pool slots are busy"

// WithBuildPoolSlot shares the configured capacity across worker processes.
func (s *Store) WithBuildPoolSlot(ctx context.Context, job ports.SupplyJob, run func() error) error {
	source, org := job.Source.Git, job.Ref.Organization
	if source == nil ||
		source.Pool == (work.ID{}) || job.Scope.InstallationID != s.installation ||
		job.Scope.OrganizationID != org || run == nil {
		return errcode.REQ006
	}
	capacity := source.MaxConcurrent
	if capacity < 1 || capacity > 32 {
		return errcode.REQ006
	}
	poolCapacity := int32(capacity)
	return s.inWorkerTx(ctx, org, func(tx pgx.Tx, q *sqlgen.Queries) error {
		var ownsBuild bool
		err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended('codename/runbuild/' || $1::uuid::text, 0))`,
			rowID(job)).Scan(&ownsBuild)
		if err != nil {
			return databaseError("could not serialize build delivery", err)
		}
		if !ownsBuild {
			return ErrBuildPoolBusy
		}
		_, err = q.TakeBuildPoolSlot(ctx, sqlgen.TakeBuildPoolSlotParams{
			Pool: org.String() + "/" + source.Pool.String(), Capacity: poolCapacity,
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrBuildPoolBusy
		}
		if err != nil {
			return databaseError("could not acquire a build pool slot", err)
		}
		return run()
	})
}

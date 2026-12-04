package postgres

import (
	"context"
	"errors"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func (db *tenantTx) lockApplicationGeneration(ctx context.Context, app work.ID) (int64, error) {
	var generation int64
	err := db.raw.QueryRow(ctx, `SELECT generation FROM applications WHERE org_id=$1 AND id=$2 FOR UPDATE`,
		db.org(), postgresID(app)).Scan(&generation)
	return generation, lookupError(err)
}

func (db *tenantTx) checkApplicationPlanIdle(ctx context.Context, app work.ID, plan model.PlanID, exclude ...work.ID) error {
	if _, err := db.lockApplicationGeneration(ctx, app); err != nil {
		return err
	}
	var operation pgtype.UUID
	err := db.raw.QueryRow(ctx, `SELECT id FROM operations WHERE org_id=$1 AND plan_id=$2`,
		db.org(), postgresID(work.ID(plan))).Scan(&operation)
	if err != nil {
		return rowError("could not load the accepted operation", err)
	}
	return db.checkApplicationIdle(ctx, app, append(exclude, operation.Bytes)...)
}

// The caller holds the application row lock until acceptance commits.
func (db *tenantTx) checkApplicationIdle(ctx context.Context, app work.ID, exclude ...work.ID) error {
	excluded := make([]pgtype.UUID, 0, len(exclude))
	for _, operation := range exclude {
		excluded = append(excluded, postgresID(operation))
	}
	var blocker pgtype.UUID
	var action, phase string
	err := db.raw.QueryRow(ctx, `
SELECT o.id,o.action,o.phase::text FROM operations o
LEFT JOIN operations parent ON o.subject_kind='Operation'
    AND (parent.org_id,parent.id,parent.scope_key)=(o.org_id,o.subject_id,o.scope_key)
WHERE o.org_id=$1 AND o.finished_at IS NULL AND o.action<>'planOperationCancel'
  AND ((o.subject_kind='Application' AND o.subject_id=$2)
    OR (parent.subject_kind='Application' AND parent.subject_id=$2))
  AND o.id<>ALL($3::uuid[])
ORDER BY o.created_at,o.id LIMIT 1`, db.org(), postgresID(app), excluded).Scan(&blocker, &action, &phase)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return databaseError("could not check active application operations", err)
	}
	return errcode.ApplicationOperationInProgress(blocker.Bytes, action, phase)
}

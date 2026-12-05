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

func (db *tenantTx) checkApplicationPlanIdle(ctx context.Context, app work.ID, plan model.PlanID, allowAdoption bool, exclude ...work.ID) error {
	if _, err := db.lockApplicationGeneration(ctx, app); err != nil {
		return err
	}
	var operation pgtype.UUID
	err := db.raw.QueryRow(ctx, `SELECT id FROM operations WHERE org_id=$1 AND plan_id=$2`,
		db.org(), postgresID(work.ID(plan))).Scan(&operation)
	if err != nil {
		return rowError("could not load the accepted operation", err)
	}
	return db.checkApplicationIdle(ctx, app, allowAdoption, append(exclude, operation.Bytes)...)
}

// Count every signed intent for an unfinished step, even if it has no matching
// adoption. The join admits only successful, scoped adoptions of transitions.
const adoptionCoverage = `SELECT coalesce(bool_and(adopted.id IS NOT NULL),false) AS complete,
  array_agg(DISTINCT adopted.id ORDER BY adopted.id) FILTER (WHERE adopted.id IS NOT NULL) AS ids
FROM operation_steps s
JOIN step_signing_intents i USING (org_id,operation_id,step_no)
JOIN signed_envelopes e USING (org_id,operation_id,step_no,sequence_no)
LEFT JOIN transition_adoptions a
  ON (a.org_id,a.previous_operation_id,a.target_id,a.resource_id)=(i.org_id,i.operation_id,i.target_id,i.resource_id)
LEFT JOIN operations adopted ON (adopted.org_id,adopted.id)=(a.org_id,a.adoption_operation_id)
  AND (i.role::text,i.authorized_action) IN (('edge','ApplyRoute'),('cluster-connector','EnsureRevision'))
  AND adopted.action='planAdoptOperationTransition' AND adopted.phase='Succeeded'
  AND (adopted.project_id,adopted.environment_id,adopted.subject_id)=(o.project_id,o.environment_id,o.id)
  AND (CASE WHEN pg_input_is_valid(a.evidence->>'Application','uuid')
            THEN (a.evidence->>'Application')::uuid END)=o.subject_id
WHERE (s.org_id,s.operation_id)=(o.org_id,o.id) AND s.completed_at IS NULL`

const adoptableApplicationHold = `o.subject_kind='Application' AND o.phase='Held' AND o.reason='result-unknown'`

func (db *tenantTx) hasTransitionAdoption(ctx context.Context, operation work.ID) (bool, error) {
	var adopted bool
	err := db.raw.QueryRow(ctx, `SELECT EXISTS (SELECT FROM transition_adoptions
WHERE (org_id,previous_operation_id)=($1,$2))`, db.org(), postgresID(operation)).Scan(&adopted)
	return adopted, databaseError("could not check adopted incident", err)
}

// The caller holds the application row lock until acceptance commits.
func (db *tenantTx) checkApplicationIdle(ctx context.Context, app work.ID, allowAdoption bool, exclude ...work.ID) error {
	excluded := make([]pgtype.UUID, 0, len(exclude))
	for _, operation := range exclude {
		excluded = append(excluded, postgresID(operation))
	}
	var blocker pgtype.UUID
	var action, phase, reason string
	var adopted, transition bool
	err := db.raw.QueryRow(ctx, `
SELECT o.id,o.action,o.phase::text,coalesce(o.reason,''), o.phase='Held' AND EXISTS (SELECT FROM transition_adoptions a
  WHERE (a.org_id,a.previous_operation_id)=(o.org_id,o.id)),
  o.phase='Held' AND o.reason='result-unknown' AND EXISTS (
    SELECT FROM operation_steps s JOIN step_signing_intents i USING (org_id,operation_id,step_no)
    JOIN signed_envelopes e USING (org_id,operation_id,step_no,sequence_no)
    WHERE (s.org_id,s.operation_id)=(o.org_id,o.id) AND s.completed_at IS NULL
      AND (i.role::text,i.authorized_action) IN (('edge','ApplyRoute'),('cluster-connector','EnsureRevision'))
  )
FROM operations o
LEFT JOIN operations parent ON o.subject_kind='Operation'
    AND (parent.org_id,parent.id,parent.scope_key)=(o.org_id,o.subject_id,o.scope_key)
WHERE o.org_id=$1 AND o.finished_at IS NULL AND o.action<>'planOperationCancel'
  AND ((o.subject_kind='Application' AND o.subject_id=$2)
    OR (parent.subject_kind='Application' AND parent.subject_id=$2))
  AND o.id<>ALL($3::uuid[])
  AND NOT ($4::boolean AND `+adoptableApplicationHold+`
    AND (SELECT coverage.complete FROM (`+adoptionCoverage+`) coverage))
ORDER BY o.created_at,o.id LIMIT 1`, db.org(), postgresID(app), excluded, allowAdoption).Scan(&blocker, &action, &phase, &reason, &adopted, &transition)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return databaseError("could not check active application operations", err)
	}
	return errcode.ApplicationOperationInProgress(blocker.Bytes, action, phase, reason, adopted, transition)
}

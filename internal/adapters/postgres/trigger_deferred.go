package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type deferredGitHubBuild struct {
	app, observation, blocker pgtype.UUID
	transition                int64
	deferredAt                time.Time
	commit                    string
}

func (tx *tenantTx) deferGitHubBuild(ctx context.Context, observation, app, blocker work.ID) error {
	if err := tx.supersedeDeferredGitHubBuild(ctx, app); err != nil {
		return err
	}
	row := deferredGitHubBuild{app: postgresID(app), observation: postgresID(observation), blocker: postgresID(blocker)}
	err := tx.raw.QueryRow(ctx, `
INSERT INTO deferred_github_triggers
    (org_id,application_id,source_id,source_ref,transition_no,observation_id,blocking_operation_id)
SELECT org_id,$3,source_id,source_ref,transition_no,id,$4
FROM trigger_observations WHERE org_id=$1 AND id=$2
RETURNING transition_no`, tx.org(), row.observation, row.app, row.blocker).Scan(&row.transition)
	if err != nil {
		return rowError("could not defer GitHub transition", err)
	}
	return tx.auditDeferredGitHubBuild(ctx, "trigger.deferred", row)
}

func (tx *tenantTx) supersedeDeferredGitHubBuild(ctx context.Context, app work.ID) error {
	row := deferredGitHubBuild{app: postgresID(app)}
	err := tx.raw.QueryRow(ctx, `DELETE FROM deferred_github_triggers WHERE org_id=$1 AND application_id=$2
RETURNING observation_id, blocking_operation_id, transition_no`, tx.org(), row.app).
		Scan(&row.observation, &row.blocker, &row.transition)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return databaseError("could not retire deferred GitHub transition", err)
	}
	return tx.auditDeferredGitHubBuild(ctx, "trigger.superseded", row)
}

func (tx *tenantTx) auditDeferredGitHubBuild(ctx context.Context, action string, row deferredGitHubBuild) error {
	fields, err := json.Marshal(struct {
		Transition  int64   `json:"transitionNo"`
		Observation work.ID `json:"observationRef"`
		Application work.ID `json:"applicationRef"`
		Blocker     work.ID `json:"blockingOperationRef"`
	}{row.transition, row.observation.Bytes, row.app.Bytes, row.blocker.Bytes})
	if err != nil {
		return err
	}
	return databaseError("could not audit deferred GitHub transition", tx.queries.WriteTenantAudit(ctx, sqlgen.WriteTenantAuditParams{
		OrgID: tx.org(), SubjectActor: postgresID(work.ID(tx.session.PrincipalID())), RequestID: row.observation,
		Action: action, Result: "completed", SafeFields: fields,
	}))
}

func (tx *tenantTx) retryDeferredGitHubBuilds(ctx context.Context, ids ports.IDSource, head ports.GitHubHeadObservation, materialize bool) error {
	source := postgresID(work.ID(head.Revision.Source))
	rows, err := tx.raw.Query(ctx, `
SELECT d.application_id,d.observation_id,d.blocking_operation_id,d.transition_no,d.deferred_at,o.observed_sha
FROM deferred_github_triggers d
JOIN trigger_observations o ON (o.org_id,o.id)=(d.org_id,d.observation_id)
WHERE (d.org_id,d.source_id,d.source_ref)=($1,$2,$3) ORDER BY d.application_id`, tx.org(), source, string(head.Revision.Ref))
	if err != nil {
		return databaseError("could not read deferred GitHub transitions", err)
	}
	deferred, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (deferredGitHubBuild, error) {
		var d deferredGitHubBuild
		err := row.Scan(&d.app, &d.observation, &d.blocker, &d.transition, &d.deferredAt, &d.commit)
		return d, err
	})
	if err != nil || len(deferred) == 0 {
		return databaseError("could not read deferred GitHub transitions", err)
	}
	if err := tx.lockBuildIntakeTrust(ctx); err != nil {
		return err
	}
	apps, err := tx.queries.ReadTriggeredApps(ctx, sqlgen.ReadTriggeredAppsParams{OrgID: tx.org(), SourceID: source})
	if err != nil {
		return databaseError("could not read registered applications for deferred GitHub head", err)
	}
	byID := make(map[pgtype.UUID]sqlgen.ReadTriggeredAppsRow, len(apps))
	for _, app := range apps {
		byID[app.ID] = app
	}
	for _, row := range deferred {
		app, found := byID[row.app]
		if !found {
			continue
		}
		if err := tx.retryDeferredGitHubBuild(ctx, ids, head, materialize, app, row); err != nil {
			return err
		}
	}
	return nil
}

func (tx *tenantTx) retryDeferredGitHubBuild(ctx context.Context, ids ports.IDSource, head ports.GitHubHeadObservation,
	materialize bool, app sqlgen.ReadTriggeredAppsRow, row deferredGitHubBuild) error {
	generation, err := tx.lockApplicationGeneration(ctx, app.ID.Bytes)
	if err != nil {
		return err
	}
	if err := tx.checkApplicationIdle(ctx, app.ID.Bytes, true); err != nil {
		if errcode.BlockingOperation(err) != (work.ID{}) {
			return nil
		}
		return err
	}
	var overridden bool
	err = tx.raw.QueryRow(ctx, `
SELECT EXISTS (
    SELECT FROM operations o
    JOIN change_plans p ON (p.org_id,p.id,p.plan_digest)=(o.org_id,o.plan_id,o.plan_digest)
    LEFT JOIN operations parent ON o.subject_kind='Operation' AND (parent.org_id,parent.id,parent.scope_key)=(o.org_id,o.subject_id,o.scope_key)
    WHERE o.org_id=$1 AND o.created_at>$3 AND p.actor_kind IN ('human','ai') AND (
        (o.subject_kind='Application' AND o.subject_id=$2 AND o.action IN ('planAppDeploy','planReleaseRollback'))
        OR (parent.subject_kind='Application' AND parent.subject_id=$2 AND o.action='planResolveHeldOperation'
            AND p.typed_input->>'resolution'='rollback')
    )
)`, tx.org(), row.app, row.deferredAt).Scan(&overridden)
	if err != nil {
		return databaseError("could not review newer application operations", err)
	}
	if overridden {
		return tx.supersedeDeferredGitHubBuild(ctx, app.ID.Bytes)
	}
	app.Generation = generation
	head.Revision.Commit = row.commit
	if err := tx.insertTriggeredBuild(ctx, ids, head, row.observation.Bytes, app, materialize); err != nil {
		return err
	}
	return tx.deleteDeferredGitHubBuild(ctx, row.app)
}

func (tx *tenantTx) deleteDeferredGitHubBuild(ctx context.Context, app pgtype.UUID) error {
	_, err := tx.raw.Exec(ctx, `DELETE FROM deferred_github_triggers WHERE org_id=$1 AND application_id=$2`, tx.org(), app)
	return databaseError("could not remove deferred GitHub transition", err)
}

func (tx *tenantTx) deleteDeferredGitHubBranches(ctx context.Context, source pgtype.UUID, branch string) error {
	_, err := tx.raw.Exec(ctx, `DELETE FROM deferred_github_triggers
WHERE org_id=$1 AND source_id=$2 AND source_ref<>CASE WHEN left($3,11)='refs/heads/' THEN $3 ELSE 'refs/heads/' || $3 END`,
		tx.org(), source, branch)
	return databaseError("could not remove deferred triggers for the previous branch", err)
}

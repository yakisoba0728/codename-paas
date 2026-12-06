package postgres

import (
	"context"
	"crypto/rand"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/domain/releases"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// KubernetesStep is the worker's reading of one connector step. The signer
// derives the same facts on its own before it signs.
type KubernetesStep struct {
	Project, Environment, Application, Service, Revision, Placement, Target, Agent ports.ID
	Namespace, Repository                                                          string
	Port                                                                           uint32
	ImageDigest                                                                    work.Digest
	Policy, Generation, Enrollment                                                 uint64
	RestartOrdinal, PreviousOrdinal                                                uint64
	Limits                                                                         releases.Limits
	RequiredNodeLabels                                                             []runtime.KubernetesNodeLabel
}

// connectorPlacementLabelsJoin reads the node labels declared by the revision being placed.
const connectorPlacementLabelsJoin = `
LEFT JOIN LATERAL (SELECT entry->'scheduling'->'require' AS require
    FROM jsonb_array_elements(CASE WHEN jsonb_typeof(revision.immutable_spec->'placements')='array'
         THEN revision.immutable_spec->'placements' END) AS entry
    WHERE entry->>'name'=placement.name::text
    LIMIT 1
) AS revision_placement ON true`

// connectorNodeLabels are the node labels an approved placement requires, in key order.
func connectorNodeLabels(require []byte) ([]runtime.KubernetesNodeLabel, error) {
	labels, err := requiredLabels(require)
	var required []runtime.KubernetesNodeLabel
	for _, key := range slices.Sorted(maps.Keys(labels)) {
		required = append(required, runtime.KubernetesNodeLabel{Key: key, Value: labels[key]})
	}
	return required, err
}

const connectorRestartJoin = `
LEFT JOIN approved_restart_steps AS restart
    ON (restart.org_id, restart.plan_id, restart.plan_digest, restart.placement_id, restart.target_id)
     = (o.org_id, p.id, p.plan_digest, placement.id, target.id)
    AND o.action='planAppRestart'`

const connectorRestartReviewJoin = `
LEFT JOIN LATERAL (
    SELECT "Revision" AS revision_id, "Before" AS previous_ordinal,
           "After" AS issued_ordinal, "Interruption" <> '' AS interrupts
    FROM jsonb_to_recordset(CASE WHEN o.action='planAppRestart' THEN p.sanitized_diff->0->'Changes' END)
      AS review("Placement" uuid, "Target" uuid, "Revision" uuid,
                "Before" bigint, "After" bigint, "Interruption" text)
    WHERE ("Placement", "Target") = (placement.id, target.id)
) AS restart ON true`

const connectorApprovedRevisionJoin = `
JOIN revisions AS revision ON (revision.org_id,revision.application_id)=(application.org_id,application.id)
  AND (revision.id=restart.revision_id
    OR (o.action='planAppDeploy' AND (revision.id::text=p.typed_input->>'revisionRef'
         OR (p.typed_input ? 'oci' AND (revision.origin_operation_id=o.id AND revision.origin_plan_id=p.id
             OR revision.id=release.revision_id))))
    OR (o.action IN ('planReleaseRollback','planResolveHeldOperation') AND revision.id=release.revision_id))`

const connectorReleaseApproval = `
  AND ((o.action='planAppDeploy' AND (
        p.typed_input->'placementRefs' ? placement.id::text OR (
            coalesce(p.typed_input->'placementRefs','null'::jsonb) IN ('null'::jsonb,'[]'::jsonb) AND EXISTS (
                SELECT FROM release_placements approved
                WHERE (approved.org_id,approved.release_id,approved.placement_id)=(o.org_id,release.id,placement.id)
            )
        )
    ) AND
    (p.typed_input ? 'revisionRef' OR (
        p.typed_input->'oci'->>'digest' = 'sha256:' || encode(artifact.digest::bytea, 'hex')
        AND coalesce(p.typed_input->'oci'->>'registryRef', application.registry_id::text) = registry.id::text
    )))
    OR (o.action='planReleaseRollback' AND p.typed_input->>'placementRef'=placement.id::text
        AND coalesce(p.typed_input->>'revisionRef',revision.id::text)=revision.id::text
        AND EXISTS (
            SELECT FROM release_placements approved
            WHERE (approved.org_id,approved.release_id,approved.placement_id)=(o.org_id,release.id,placement.id)
        ))
    OR ` + heldRollbackRuntimeApproval + `
    OR (o.action='planAppRestart' AND o.release_id IS NULL AND NOT restart.interrupts
        AND restart.issued_ordinal=placement.issued_restart_ordinal AND EXISTS (
            SELECT FROM agent_progress_checkpoints c
            WHERE (c.org_id,c.agent_id,c.trust_generation,c.enrollment_generation)
                = (o.org_id,agent.id,o.trust_generation,agent.enrollment_generation)
                AND c.restart_capable AND c.docker_workload_lease_until > statement_timestamp()
        ))
  )`

const kubernetesStepInput = `
SELECT o.project_id, o.environment_id, application.id, service.id, revision.id, placement.id, target.id, agent.id,
       binding.namespace::text, image.repository, artifact.digest::bytea, backend.number,
       o.policy_generation::bigint, application.generation::bigint, agent.enrollment_generation::bigint,
       coalesce(restart.issued_ordinal,0)::bigint, coalesce(restart.previous_ordinal,0)::bigint,
       coalesce(rollout.min_ready,-1), coalesce(rollout.drain,-1), revision_placement.require
FROM operations AS o
JOIN change_plans AS p ON (p.org_id, p.id, p.plan_digest) = (o.org_id, o.plan_id, o.plan_digest)` + approvedRolloutReleaseJoin + `
JOIN applications AS application ON (application.org_id, application.id) = (o.org_id, ` + approvedRolloutApplication + `)
JOIN placements AS placement ON (placement.org_id, placement.application_id) = (application.org_id, application.id)
JOIN services AS service ON (service.org_id, service.id) = (placement.org_id, placement.service_id)
JOIN placement_group_targets AS member ON (member.org_id, member.group_id) = (placement.org_id, placement.group_id)
JOIN targets AS target ON (target.org_id, target.id) = (member.org_id, member.target_id)
JOIN clusters cluster ON (cluster.org_id,cluster.id)=(target.org_id,target.cluster_id) AND cluster.decommissioned_at IS NULL
JOIN cluster_bindings AS binding ON (binding.org_id, binding.project_id, binding.environment_id, binding.cluster_id)
    = (o.org_id, o.project_id, o.environment_id, target.cluster_id)
JOIN agents AS agent ON (agent.org_id, agent.target_id) = (target.org_id, target.id)` + connectorRestartReviewJoin + connectorApprovedRevisionJoin + `
JOIN revision_artifacts AS ra ON (ra.org_id, ra.revision_id) = (revision.org_id, revision.id)
JOIN artifact_submissions AS artifact ON (artifact.org_id, artifact.id) = (ra.org_id, ra.artifact_id)
JOIN registry_accounts AS registry ON (registry.org_id, registry.id) = (artifact.org_id, artifact.registry_id)` + revisionImageJoin + rolloutLimitsJoin + connectorPlacementLabelsJoin + `
WHERE o.org_id = $1 AND o.id = $2 AND o.trust_generation = $3 AND placement.id = $4
  AND o.authority = 'managed' AND o.scope_kind = 'environment' AND p.phase = 'Applied'` + matchesRevisionImage + approvedRolloutGeneration + `
  AND placement.desired_replicas = 1 AND member.runtime = 'kubernetes' AND target.runtime = 'kubernetes'
  AND agent.approved_at IS NOT NULL AND agent.revoked_at IS NULL AND agent.trust_generation = o.trust_generation
  AND agent.approved_roles = ARRAY['cluster-connector']::agent_role[]` + connectorReleaseApproval + ` LIMIT 2`

// PlacedRevision is what one revision of a connector service declares for its
// placement: the image, the port its routes use and the node labels it requires.
type PlacedRevision struct {
	ID                 ports.ID
	Repository         string
	ImageDigest        work.Digest
	Port               uint32
	RequiredNodeLabels []runtime.KubernetesNodeLabel
}

// placedRevision reads a revision of the placement's service under the guards
// of an approved one. A selector restoration returns to it.
const placedRevision = `
SELECT image.repository, artifact.digest::bytea, backend.number, revision_placement.require
FROM placements AS placement
JOIN services AS service ON (service.org_id, service.id) = (placement.org_id, placement.service_id)
JOIN revisions AS revision ON (revision.org_id, revision.application_id) = (placement.org_id, placement.application_id)
JOIN revision_artifacts AS ra ON (ra.org_id, ra.revision_id) = (revision.org_id, revision.id)
JOIN artifact_submissions AS artifact ON (artifact.org_id, artifact.id) = (ra.org_id, ra.artifact_id)
JOIN registry_accounts AS registry ON (registry.org_id, registry.id) = (artifact.org_id, artifact.registry_id)` + revisionImageJoin + connectorPlacementLabelsJoin + `
WHERE placement.org_id = $1 AND placement.id = $2 AND service.id = $3 AND revision.id = $4
  AND registry.pull_version_id IS NULL` + matchesRevisionImage + `
  AND NOT EXISTS (SELECT FROM revision_secrets s WHERE s.org_id = revision.org_id AND s.revision_id = revision.id)
LIMIT 2`

// loadPlacedRevision answers pgx.ErrNoRows unless exactly one shape qualifies.
func loadPlacedRevision(ctx context.Context, tx pgx.Tx, org, placement, service, revision ports.ID) (PlacedRevision, error) {
	placed := PlacedRevision{ID: revision}
	var digest, require []byte
	var port int32
	rows, err := tx.Query(ctx, placedRevision, postgresID(org), postgresID(placement), postgresID(service), postgresID(revision))
	if err != nil {
		return placed, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return placed, err
		}
		return placed, pgx.ErrNoRows
	}
	if err := rows.Scan(&placed.Repository, &digest, &port, &require); err != nil {
		return placed, err
	}
	if rows.Next() || len(digest) != len(placed.ImageDigest) || port <= 0 || port > 65535 {
		return placed, pgx.ErrNoRows
	}
	placed.ImageDigest, placed.Port = work.Digest(digest), unsignedStepNumber(port)
	if placed.RequiredNodeLabels, err = connectorNodeLabels(require); err != nil {
		return placed, err
	}
	return placed, rows.Err()
}

// PrepareKubernetesStep leases one connector step and records its signing
// intent. A selector restoration names the revision it returns to.
func (store *Store) PrepareKubernetesStep(ctx context.Context, key ports.StepKey, placement, restored ports.ID, action work.ActionKind,
	input func(KubernetesStep) ([]byte, work.Digest, error)) (ports.LeaseFence, error) {
	authorized := kubernetesIntentAction(action)
	if key.HolderID == (work.ID{}) || placement == (work.ID{}) || authorized == "" {
		return ports.LeaseFence{}, errcode.WORK001
	}
	var fence ports.LeaseFence
	var held bool
	err := store.inWorkerTx(ctx, key.OrganizationID, func(tx pgx.Tx, q *sqlgen.Queries) error {
		if _, err := store.lockOperation(ctx, q, key); err != nil {
			return err
		}
		source, err := loadSelectedStep(ctx, tx, key, placement, restored)
		if err != nil {
			return err
		}
		raw, digest, err := input(source)
		if err != nil {
			return err
		}
		if err := databaseError("could not materialize connector step", q.InsertWorkStep(ctx, sqlgen.InsertWorkStepParams{
			OrgID: postgresID(key.OrganizationID), OperationID: postgresID(ports.ID(key.OperationID)), StepNo: signedStepNumber(uint32(key.Step)),
			Digest: digest[:], TargetID: postgresID(source.Target), AgentID: postgresID(source.Agent),
		})); err != nil {
			return err
		}
		fence, err = store.acquireStep(ctx, q, key)
		if errors.Is(err, errcode.WORK002) {
			held = true
			return nil
		}
		if err != nil {
			return err
		}
		if fence.WorkDigest != digest {
			return errcode.WORK001
		}
		return insertStepIntent(ctx, tx, fence, stepIntent{
			Target: source.Target, Agent: source.Agent, Resource: source.Service, Generation: source.Generation,
			Policy: source.Policy, Enrollment: source.Enrollment, Role: "cluster-connector", Action: authorized,
		}, raw)
	})
	if err == nil && held {
		err = errcode.WORK002
	}
	return fence, err
}

// loadSelectedStep reads the step with the revision its work describes: the
// one the plan approved, or the restored one.
func loadSelectedStep(ctx context.Context, tx pgx.Tx, key ports.StepKey, placement, restored ports.ID) (KubernetesStep, error) {
	source, err := loadKubernetesStep(ctx, tx, key, placement)
	if err != nil || restored == (ports.ID{}) {
		return source, err
	}
	placed, err := loadPlacedRevision(ctx, tx, key.OrganizationID, source.Placement, source.Service, restored)
	if errors.Is(err, pgx.ErrNoRows) {
		return source, errcode.WORK001
	}
	if err != nil {
		return source, databaseError("could not load the restored connector revision", err)
	}
	source.Revision, source.Repository, source.ImageDigest, source.Port, source.RequiredNodeLabels =
		placed.ID, placed.Repository, placed.ImageDigest, placed.Port, placed.RequiredNodeLabels
	return source, nil
}

func kubernetesIntentAction(action work.ActionKind) string {
	if action == work.ActionEnsureRevision {
		return "EnsureRevision"
	}
	if action == work.ActionRetireRevision {
		return "RetireRevision"
	}
	return ""
}

// KubernetesRolloutStep reads the approved candidate for worker-side Verify.
func (store *Store) KubernetesRolloutStep(ctx context.Context, key ports.StepKey, placement ports.ID) (KubernetesStep, error) {
	var step KubernetesStep
	err := store.inWorkerTx(ctx, key.OrganizationID, func(tx pgx.Tx, _ *sqlgen.Queries) error {
		var err error
		step, err = loadKubernetesStep(ctx, tx, key, placement)
		return err
	})
	return step, err
}

func loadKubernetesStep(ctx context.Context, tx pgx.Tx, key ports.StepKey, placementID ports.ID) (KubernetesStep, error) {
	var step KubernetesStep
	var project, env, app, service, revision, placement, target, agent pgtype.UUID
	var digest, require []byte
	var port, minReady, drain int32
	var policy, generation, enrollment, issued, previous int64
	rows, err := tx.Query(ctx, kubernetesStepInput, postgresID(key.OrganizationID), postgresID(ports.ID(key.OperationID)),
		signedStepGeneration(uint64(key.TrustGeneration)), postgresID(placementID))
	if err != nil {
		return step, databaseError("could not load planned connector step", err)
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return step, databaseError("could not load planned connector step", err)
		}
		return step, errcode.WORK001
	}
	if err := rows.Scan(&project, &env, &app, &service, &revision, &placement, &target, &agent, &step.Namespace, &step.Repository,
		&digest, &port, &policy, &generation, &enrollment, &issued, &previous, &minReady, &drain, &require); err != nil {
		return step, databaseError("could not read planned connector step", err)
	}
	if rows.Next() || len(digest) != len(step.ImageDigest) || port <= 0 || port > 65535 {
		return step, errcode.WORK001
	}
	step.Project, step.Environment, step.Application, step.Service = project.Bytes, env.Bytes, app.Bytes, service.Bytes
	step.Revision, step.Placement, step.Target, step.Agent = revision.Bytes, placement.Bytes, target.Bytes, agent.Bytes
	step.Port, step.ImageDigest = unsignedStepNumber(port), work.Digest(digest)
	step.Policy, step.Generation, step.Enrollment = unsignedCounter(policy), unsignedCounter(generation), unsignedCounter(enrollment)
	step.RestartOrdinal, step.PreviousOrdinal = unsignedCounter(issued), unsignedCounter(previous)
	if step.Limits, err = rolloutLimits(minReady, drain, releases.MaxConnectorDrainTimeout); err != nil {
		return step, err
	}
	if step.RequiredNodeLabels, err = connectorNodeLabels(require); err != nil {
		return step, err
	}
	return step, databaseError("could not finish planned connector step", rows.Err())
}

type stepIntent struct {
	Target, Agent, Resource        ports.ID
	Generation, Policy, Enrollment uint64
	Role, Action                   string
}

// insertStepIntent claims the resource fence and records the proposal for the signer.
// At an unchanged resource generation the fence passes to a different work only
// after the node settled the holder, so two stages never overlap on one resource.
func insertStepIntent(ctx context.Context, tx pgx.Tx, fence ports.LeaseFence, intent stepIntent, raw []byte) error {
	key := fence.Key
	if err := lockTransitionResource(ctx, tx, key.OrganizationID, intent.Target, intent.Resource); err != nil {
		return err
	}
	if handled, err := insertHeldRetryIntent(ctx, tx, fence, intent, raw); handled || err != nil {
		return err
	}
	var resourceFence int64
	err := tx.QueryRow(ctx, `
INSERT INTO resource_fences (org_id, target_id, resource_id, resource_generation, fence_token, work_digest)
VALUES ($1,$2,$3,$4,1,$5)
ON CONFLICT (org_id, target_id, resource_id) DO UPDATE
SET resource_generation = excluded.resource_generation, fence_token = resource_fences.fence_token + 1, work_digest = excluded.work_digest
WHERE resource_fences.resource_generation < excluded.resource_generation
   OR (resource_fences.resource_generation = excluded.resource_generation AND EXISTS (
        SELECT FROM step_signing_intents AS prior
        WHERE (prior.org_id, prior.target_id, prior.resource_id) = ($1,$2,$3)
          AND prior.resource_fence = resource_fences.fence_token AND prior.work_digest = resource_fences.work_digest
          AND CASE WHEN prior.work_digest = excluded.work_digest
              THEN (prior.operation_id, prior.step_no, prior.attempt) = ($6,$7,$8-1)
              ELSE EXISTS (
                  SELECT FROM work_receipts AS receipt
                  WHERE (receipt.org_id, receipt.operation_id, receipt.step_no, receipt.sequence_no)
                      = (prior.org_id, prior.operation_id, prior.step_no, prior.sequence_no)
                    AND receipt.phase IN ('Completed', 'Rejected'))
              END))
RETURNING fence_token::bigint`, postgresID(key.OrganizationID), postgresID(intent.Target), postgresID(intent.Resource),
		signedStepGeneration(intent.Generation), fence.WorkDigest[:], postgresID(ports.ID(key.OperationID)),
		signedStepNumber(uint32(key.Step)), signedStepNumber(fence.Attempt)).Scan(&resourceFence)
	if errors.Is(err, pgx.ErrNoRows) {
		return errcode.WORK001
	}
	if err != nil {
		return databaseError("could not claim resource fence", err)
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	issued := time.Now().UTC().Truncate(time.Microsecond)
	expires := min(25*time.Second, fence.ExpiresAt.Sub(issued))
	_, err = tx.Exec(ctx, `
INSERT INTO step_signing_intents (org_id, operation_id, step_no, sequence_no, attempt, target_id, agent_id, role,
 resource_id, resource_generation, resource_fence, work_digest, nonce, authorized_action, canonical_input,
 issued_at, expires_at, policy_generation, enrollment_generation, trust_generation, lease_fence)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8::agent_role,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21)`,
		postgresID(key.OrganizationID), postgresID(ports.ID(key.OperationID)), signedStepNumber(uint32(key.Step)),
		signedStepGeneration(uint64(fence.Attempt)), signedStepNumber(fence.Attempt), postgresID(intent.Target), postgresID(intent.Agent),
		intent.Role, postgresID(intent.Resource), signedStepGeneration(intent.Generation), resourceFence, fence.WorkDigest[:], nonce[:],
		intent.Action, raw, issued, issued.Add(expires), signedStepGeneration(intent.Policy), signedStepGeneration(intent.Enrollment),
		signedStepGeneration(uint64(key.TrustGeneration)), signedStepGeneration(uint64(fence.Token)))
	return databaseError("could not record proposed work intent", err)
}

// SettleKubernetesCommand records a connector command that carries no node work
// of its own and enqueues the stage after it in the same transaction.
func (store *Store) SettleKubernetesCommand(ctx context.Context, scope model.TenantScope, app work.ID, key ports.StepKey, token releases.Token) error {
	return store.updateRollout(ctx, scope, app, func(db *tenantTx, state *releases.State) error {
		run := state.Run
		if run == nil || run.Current == nil || run.Current.Token != token || !settlesWithoutNodeWork(run) {
			return errcode.WORK001
		}
		if token.Phase == releases.Drain && run.Current.Retiring.ID != (work.ID{}) {
			if err := db.awaitConnectorDrain(ctx, key, run.Current.PlacementID, run.Results[len(run.Results)-1].ObservedAt); err != nil {
				return err
			}
		}
		if err := state.Record(releases.Result{Token: token, Effect: releases.Succeeded, ObservedAt: time.Now().UTC()}); err != nil {
			return err
		}
		return enqueueNextRollout(ctx, db, state, key)
	})
}

type connectorDrainPending time.Duration

func (connectorDrainPending) Error() string { return "the previous connector revision is draining" }

func (d connectorDrainPending) RetryAfter() time.Duration { return time.Duration(d) }

func (db *tenantTx) awaitConnectorDrain(ctx context.Context, key ports.StepKey, placement work.ID, verified time.Time) error {
	var minReady, drain int32
	err := db.raw.QueryRow(ctx, `
SELECT coalesce(rollout.min_ready,-1), coalesce(rollout.drain,-1)
FROM operations AS o
JOIN change_plans AS p ON (p.org_id,p.id,p.plan_digest)=(o.org_id,o.plan_id,o.plan_digest)`+approvedRolloutReleaseJoin+`
JOIN applications AS application ON (application.org_id,application.id)=(o.org_id,`+approvedRolloutApplication+`)
JOIN release_placements AS chosen ON (chosen.org_id,chosen.release_id,chosen.placement_id)=(o.org_id,release.id,$4)
JOIN placements AS placement ON (placement.org_id,placement.application_id,placement.id)=(application.org_id,application.id,chosen.placement_id)`+rolloutLimitsJoin+`
WHERE (o.org_id,o.id,o.trust_generation)=($1,$2,$3) AND p.phase='Applied'`+approvedRolloutGeneration,
		db.org(), postgresID(work.ID(key.OperationID)), signedStepGeneration(uint64(key.TrustGeneration)), postgresID(placement)).
		Scan(&minReady, &drain)
	if errors.Is(err, pgx.ErrNoRows) {
		return errcode.WORK001
	}
	if err != nil {
		return databaseError("could not read connector drain approval", err)
	}
	limits, err := rolloutLimits(minReady, drain, releases.MaxConnectorDrainTimeout)
	if err != nil {
		return err
	}
	if remaining := time.Until(verified.Add(limits.DrainTimeout)); remaining > 0 {
		return connectorDrainPending(remaining)
	}
	return nil
}

// settlesWithoutNodeWork lists the connector commands whose effect an earlier
// signed receipt already established. Verify follows the receipt that created
// the candidate, and the node checks readiness itself before it moves the
// selector. Drain follows the selector the node last confirmed, and Retire is
// empty when no earlier revision was serving.
func settlesWithoutNodeWork(run *releases.Run) bool {
	cmd := run.Current
	if cmd.Token.Target.Kind != work.RuntimeKubernetes || cmd.Restart || len(run.Results) == 0 {
		return false
	}
	last := run.Results[len(run.Results)-1]
	if last.Effect != releases.Succeeded || last.Token.Target != cmd.Token.Target || last.Token.Sequence+1 != cmd.Token.Sequence {
		return false
	}
	switch cmd.Token.Phase {
	case releases.Verify:
		return last.Token.Phase == releases.Prepare
	case releases.Drain:
		return last.Token.Phase == releases.VerifyServing || last.Token.Phase == releases.RestoreSelector
	case releases.Retire:
		return last.Token.Phase == releases.Drain && cmd.Retiring == (releases.Revision{})
	case releases.Prepare, releases.Shift, releases.VerifyServing, releases.RestoreSelector, releases.Restore:
	}
	return false
}

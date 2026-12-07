package postgres

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/domain/releases"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type DockerStep struct {
	Project, Environment, Application, Service, Revision, Placement, Assignment, Target, Agent ports.ID
	Resource, Server                                                                           ports.ID
	Slot, Port, Replicas                                                                       uint32
	Repository                                                                                 string
	ImageDigest                                                                                work.Digest
	PullVersion, PullSecret                                                                    work.ID
	PullDelivery                                                                               bool
	PullKey                                                                                    work.Digest
	RuntimeSecrets                                                                             DockerSecretBindings
	RuntimeDelivery                                                                            DockerSecretBinding
	Policy, Generation, Enrollment, RestartOrdinal                                             uint64
	// Stage is the lifecycle stage of the step. Lifecycle is unset for a deployment without a release.
	Stage       RolloutStage
	LogicalStep work.StepNumber
	Lifecycle   bool
	Limits      releases.Limits
	Routes      uint32
	Shift       DockerRouteShift
	HasShift    bool
}

// RolloutStage is the position of a step within the four stages one target runs.
type RolloutStage uint32

const (
	StagePrepare RolloutStage = iota
	StageVerify
	StageShift
	StageDrain
	rolloutStages
)

func (step DockerStep) action() (string, error) {
	if step.PullDelivery || step.RuntimeDelivery != (DockerSecretBinding{}) {
		return "DeliverSecret", nil
	}
	switch step.Stage {
	case StagePrepare:
		return "EnsureRevision", nil
	case StageShift:
		return "ApplyRoute", nil
	case StageDrain:
		return "RetireRevision", nil
	case StageVerify, rolloutStages:
	}
	return "", errcode.WORK001
}

// rolloutLimitsJoin reads the limits the API stored with the placement in the application spec.
// A missing limit is -1 and a limit outside the schema is -2.
const rolloutLimitsJoin = `
LEFT JOIN LATERAL (
    SELECT CASE WHEN NOT coalesce(entry->'rollout' ? 'minReadySeconds', false) THEN -1
                WHEN entry->'rollout'->>'minReadySeconds' ~ '^[0-9]{1,3}$' THEN (entry->'rollout'->>'minReadySeconds')::integer
                ELSE -2 END AS min_ready,
           CASE WHEN NOT coalesce(entry->'rollout' ? 'drainTimeout', false) THEN -1
                WHEN entry->'rollout'->>'drainTimeout' ~ '^[0-9]{1,3}$' THEN (entry->'rollout'->>'drainTimeout')::integer
                ELSE -2 END AS drain
    FROM jsonb_array_elements(
        CASE WHEN jsonb_typeof(application.spec->'placements') = 'array' THEN application.spec->'placements' END) AS entry
    WHERE entry->>'name' = placement.name::text
    LIMIT 1
) AS rollout ON true`

const approvedRolloutReleaseJoin = `
LEFT JOIN releases AS release ON (release.org_id,release.id)=(o.org_id,o.release_id)
  AND (release.application_id=o.subject_id OR o.action='planResolveHeldOperation')`

const approvedRolloutApplication = `(CASE WHEN o.action='planResolveHeldOperation' THEN release.application_id ELSE o.subject_id END)`

const heldRollbackRuntimeApproval = `
  (o.action='planResolveHeldOperation' AND p.actor_kind='human' AND p.typed_input->>'resolution'='rollback'
    AND o.release_id IS NOT NULL AND o.subject_kind='Operation'
    AND EXISTS (
      SELECT FROM operations parent
      WHERE (parent.org_id,parent.id,parent.project_id,parent.environment_id,parent.subject_id)=
            (o.org_id,o.subject_id,o.project_id,o.environment_id,application.id)
        AND parent.subject_kind='Application' AND parent.release_id IS NOT NULL
        AND parent.phase IN ('PartiallyApplied','Cancelled')
    )
    AND EXISTS (
      SELECT FROM release_placements rp JOIN release_placement_states healthy USING (org_id,placement_id)
      WHERE (rp.org_id,rp.release_id,rp.placement_id)=(o.org_id,release.id,placement.id)
        AND healthy.last_healthy_revision_id=release.revision_id
    )
    AND NOT EXISTS (
      SELECT FROM revision_secrets rs JOIN secret_versions sv ON (sv.org_id,sv.id)=(rs.org_id,rs.version_id)
      WHERE (rs.org_id,rs.revision_id)=(o.org_id,release.revision_id) AND sv.revoked_at IS NOT NULL
    ))`

// A changed shift is authorized by its applied human plan and the route rows
// reserved for that operation. Only the incident's release is shared.
const heldChangedShiftRuntimeApproval = `
  (o.action='planResolveHeldOperation' AND p.actor_kind='human' AND p.typed_input->>'resolution'='retry'
    AND o.release_id IS NOT NULL AND o.subject_kind='Operation' AND stage.phase=2 AND shift.id IS NOT NULL
    AND EXISTS (
      SELECT FROM operations parent
      WHERE (parent.org_id,parent.id,parent.project_id,parent.environment_id,parent.subject_id,parent.release_id,parent.trust_generation)=
            (o.org_id,o.subject_id,o.project_id,o.environment_id,application.id,o.release_id,o.trust_generation)
        AND parent.subject_kind='Application' AND parent.action='planAppDeploy'
        AND parent.phase='Held' AND parent.reason='risk-escalated' AND parent.cancel_requested_at IS NULL
    ))`

// Release acceptance advances the application and release to the same generation.
// A restart keeps the application generation that its plan reviewed.
const approvedRolloutGeneration = `
  AND (o.release_id IS NULL AND o.action <> 'planAppRestart' OR
       application.generation = CASE WHEN o.release_id IS NULL THEN p.base_generation ELSE release.generation END)`

func rolloutLimits(minReady, drain int32, maxDrain time.Duration) (releases.Limits, error) {
	limits := releases.Limits{MinReady: releases.DefaultMinReady, DrainTimeout: releases.DefaultDrainTimeout}
	if minReady != -1 {
		limits.MinReady = time.Duration(minReady) * time.Second
	}
	if drain != -1 {
		limits.DrainTimeout = time.Duration(drain) * time.Second
	}
	if minReady < -1 || drain < -1 || !limits.Valid(maxDrain) {
		return releases.Limits{}, errcode.REQ006
	}
	return limits, nil
}

// The approved route binds the service and port by name. The revision retains
// the corresponding port number even if the current application declares a new one.
const revisionImageJoin = `
CROSS JOIN LATERAL (
    SELECT substr(registry.origin, length('https://') + 1) || '/' || registry.repository AS repository,
           revision.immutable_spec->'services'->(service.name::text) AS service_spec
) AS image
CROSS JOIN LATERAL (
    SELECT count(*)::integer AS count, min(route.port_name::text) AS port_name,
           count(DISTINCT route.port_name) = 1 AS one_port
    FROM routes AS route
    WHERE (route.org_id, route.service_id, route.selected_group_id) =
          (service.org_id, service.id, placement.group_id)
) AS routed
JOIN LATERAL (
    SELECT CASE WHEN jsonb_typeof(port->'port') = 'number' AND port->>'port' ~ '^[0-9]{1,5}$'
                THEN (port->>'port')::integer ELSE 0 END AS number
    FROM jsonb_array_elements(
        CASE WHEN jsonb_typeof(image.service_spec->'ports') = 'array' THEN image.service_spec->'ports' END) AS port
    WHERE (routed.count = 0 AND port->>'protocol' IN ('tcp', 'http'))
       OR (routed.one_port AND port->>'name' = routed.port_name AND port->>'protocol' = 'http')
) AS backend ON true`

// A tag is only used to identify the repository. The approved artifact always
// pins the actual image digest, which must agree with any digest in the spec.
const matchesRevisionImage = `
  AND (
    SELECT suffix ~ '^(:[A-Za-z0-9_][A-Za-z0-9._-]{0,127})?(@sha256:[0-9a-f]{64})?$'
       AND (strpos(suffix, '@') = 0 OR split_part(suffix, '@', 2) = 'sha256:' || encode(artifact.digest::bytea, 'hex'))
    FROM (SELECT coalesce(image.service_spec->>'image', revision.immutable_spec->'source'->>'image') AS reference) AS declared
    CROSS JOIN LATERAL (SELECT substr(declared.reference, length(image.repository) + 1) AS suffix) AS tag
    WHERE starts_with(declared.reference, image.repository)
  )`

// A Git deployment takes its image from the immutable revision selected by
// its accepted release. The signer verifies the current operation's build.
const approvedGitRevision = `
      o.action = 'planAppDeploy' AND o.release_id IS NOT NULL
      AND revision.id = release.revision_id
      AND revision.verified_build_ref IS NOT NULL
      AND revision.source_sha = CASE WHEN o.authority = 'github-trigger' THEN p.typed_input->'head'->>'Commit'
                                     ELSE p.typed_input->'git'->>'sourceSha' END`

const approvedGitArtifact = approvedGitRevision + `
      AND registry.id = application.registry_id AND registry.pull_version_id IS NULL`

const dockerRevisionImage = `
  AND ((` + approvedGitArtifact + `) OR (true` + matchesRevisionImage + `))`

var dockerStepInput = `
SELECT o.project_id, o.environment_id, application.id, service.id, revision.id, placement.id, assignment.id, target.id, agent.id,
       target.server_id, assignment.slot, backend.number, image.repository, artifact.digest::bytea,
       o.policy_generation::bigint, application.generation::bigint, agent.enrollment_generation::bigint,
       CASE WHEN stage.lifecycle THEN service.id ELSE application.id END,
       CASE WHEN o.action = 'planAppRestart' THEN placement.issued_restart_ordinal ELSE 0 END::bigint,
       stage.lifecycle, stage.phase, coalesce(rollout.min_ready, -1), coalesce(rollout.drain, -1),
       routed.count, approved_shift.route_id IS NOT NULL, shift.id, shift.selected_group_id, shift.target, shift.agent,
       shift.route_generation, shift.enrollment_generation, shift.host, approved_shift.profile,
       ` + dockerShiftStep + `,stage.logical_step,
       pull.version_id,pull_version.secret_id,stage.pull_delivery,seal.key_id::bytea,placement.desired_replicas
FROM operations AS o
JOIN change_plans AS p ON (p.org_id, p.id, p.plan_digest) = (o.org_id, o.plan_id, o.plan_digest)
` + dockerStageSQL("$4", plannedRestartTargets) + `
LEFT JOIN LATERAL (
    SELECT change
    FROM jsonb_array_elements(CASE WHEN o.action = 'planAppRestart' THEN p.sanitized_diff->0->'Changes' END)
         WITH ORDINALITY AS review(change, position)
    WHERE position = stage.target_index + 1
) AS restart ON true
` + approvedRolloutReleaseJoin + `
LEFT JOIN LATERAL (
    SELECT chosen.placement_id
    FROM release_placements AS chosen
    WHERE (chosen.org_id, chosen.release_id) = (o.org_id, o.release_id)
    ORDER BY chosen.placement_id OFFSET stage.target_index LIMIT 1
) AS released ON true
JOIN applications AS application ON (application.org_id, application.id) = (o.org_id, ` + approvedRolloutApplication + `)
JOIN placements AS placement ON (placement.org_id, placement.application_id) = (application.org_id, application.id)
    AND placement.id::text = CASE WHEN o.action = 'planAppRestart' THEN restart.change->>'Placement'
                                  WHEN o.release_id IS NOT NULL THEN released.placement_id::text
                                  ELSE p.typed_input->'placementRefs'->>stage.target_index END
JOIN services AS service ON (service.org_id, service.id) = (placement.org_id, placement.service_id)
JOIN assignments AS assignment ON (assignment.org_id, assignment.placement_id) = (placement.org_id, placement.id)
JOIN targets AS target ON (target.org_id, target.id) = (assignment.org_id, assignment.target_id)
JOIN agents AS agent ON (agent.org_id, agent.target_id) = (target.org_id, target.id)
JOIN revisions AS revision ON (revision.org_id, revision.application_id) = (application.org_id, application.id)
    AND (revision.id::text = restart.change->>'Revision'
       OR (o.action = 'planAppDeploy' AND (revision.id::text = p.typed_input->>'revisionRef'
           OR (p.typed_input ? 'oci' AND (revision.origin_operation_id = o.id AND revision.origin_plan_id = p.id
               OR revision.id = release.revision_id))
           OR (` + approvedGitRevision + `)))
       OR (o.action IN ('planReleaseRollback','planResolveHeldOperation') AND revision.id = release.revision_id))
LEFT JOIN release_placement_states AS serving ON (serving.org_id, serving.placement_id) = (placement.org_id, placement.id)
JOIN revision_artifacts AS ra ON (ra.org_id, ra.revision_id) = (revision.org_id, revision.id)
JOIN artifact_submissions AS artifact ON (artifact.org_id, artifact.id) = (ra.org_id, ra.artifact_id)
JOIN registry_accounts AS registry ON (registry.org_id, registry.id) = (artifact.org_id, artifact.registry_id)
` + registryPullApprovalJoin + `
LEFT JOIN agent_sealing_keys seal
  ON (seal.org_id,seal.agent_id,seal.enrollment_generation)=(agent.org_id,agent.id,agent.enrollment_generation)
 AND seal.revoked_at IS NULL AND seal.retired_at IS NULL
` + rolloutLimitsJoin + revisionImageJoin + dockerRouteShiftJoin + `
WHERE o.org_id = $1 AND o.id = $2 AND o.trust_generation = $3
  AND (o.authority = 'managed' OR (o.authority = 'github-trigger' AND p.actor_kind = 'trigger' AND (` + approvedGitArtifact + `)))
  AND o.action IN ('planAppDeploy', 'planAppRestart', 'planReleaseRollback','planResolveHeldOperation') AND o.scope_kind = 'environment' AND p.phase = 'Applied'
` + dockerRevisionImage + approvedRolloutGeneration + registryPullApprovalPredicate + `
  AND (o.release_id IS NULL OR revision.id = release.revision_id)
  AND (
    (o.action = 'planAppDeploy' AND (p.typed_input ? 'revisionRef' OR (
      p.typed_input->'oci'->>'digest' = 'sha256:' || encode(artifact.digest::bytea, 'hex')
      AND coalesce(p.typed_input->'oci'->>'registryRef', application.registry_id::text) = registry.id::text
    ) OR (` + approvedGitArtifact + `)))
    OR (o.action = 'planAppRestart' AND o.release_id IS NULL
      AND placement.issued_restart_ordinal > 0 AND restart.change->>'After' = placement.issued_restart_ordinal::text
      AND (restart.change->>'Target', restart.change->>'Interruption') = (target.id::text, '')
      AND service.availability = 'replicated' AND serving.active_revision_id = revision.id)
    OR (o.action = 'planReleaseRollback' AND o.release_id IS NOT NULL
      AND p.typed_input->>'placementRef' = placement.id::text
      AND coalesce(p.typed_input->>'revisionRef', revision.id::text) = revision.id::text)
    OR ` + heldRollbackRuntimeApproval + `
    OR ` + heldChangedShiftRuntimeApproval + `
  )
  AND assignment.retired_at IS NULL AND ` + approvedDockerSlot("assignment") + `
  AND target.runtime = 'docker' AND agent.approved_at IS NOT NULL AND agent.revoked_at IS NULL
  AND (stage.phase <> 2 OR routed.count = 0 OR EXISTS (
    SELECT FROM servers AS workload
    WHERE (workload.org_id, workload.id) = (target.org_id, target.server_id)
      AND NOT workload.isolation_degraded
  ))
  AND agent.trust_generation = o.trust_generation AND agent.approved_roles = ARRAY['workload']::agent_role[]
LIMIT 2`

func (store *Store) PrepareDockerStep(ctx context.Context, key ports.StepKey,
	input func(DockerStep) ([]byte, work.Digest, error)) (ports.LeaseFence, error) {
	return store.prepareDockerStep(ctx, key, DockerRouteShift{}, input)
}

// PrepareDockerDiscardStep leases and records the retirement of a failed
// candidate. Its intent carries the policy generation the node's session is
// bound to, which the node checks the envelope against. The original approval
// still bounds the work: a compensation is not held for a changed policy
// (failed-candidate follow-up ruling R-1).
func (store *Store) PrepareDockerDiscardStep(ctx context.Context, key ports.StepKey,
	input func(DockerStep) ([]byte, work.Digest, error)) (ports.LeaseFence, error) {
	return store.prepareDockerStepWith(ctx, key, DockerRouteShift{}, true, input)
}

func (store *Store) prepareDockerStep(ctx context.Context, key ports.StepKey, approved DockerRouteShift,
	input func(DockerStep) ([]byte, work.Digest, error)) (ports.LeaseFence, error) {
	return store.prepareDockerStepWith(ctx, key, approved, false, input)
}

// bindDockerStep binds the approved route shift, and gives a discard the
// organization's current policy generation, the one the node's session is
// bound to.
func bindDockerStep(ctx context.Context, tx pgx.Tx, key ports.StepKey, source *DockerStep, approved DockerRouteShift, discard bool) error {
	if err := source.bindRoute(approved); err != nil || !discard {
		return err
	}
	if source.Stage != StageDrain {
		return errcode.WORK001
	}
	var policy int64
	if err := tx.QueryRow(ctx, `SELECT policy_generation::bigint FROM organizations WHERE id=$1`,
		postgresID(key.OrganizationID)).Scan(&policy); err != nil {
		return databaseError("could not read the session policy generation", err)
	}
	source.Policy = max(source.Policy, unsignedCounter(policy))
	return nil
}

func (store *Store) prepareDockerStepWith(ctx context.Context, key ports.StepKey, approved DockerRouteShift, discard bool,
	input func(DockerStep) ([]byte, work.Digest, error)) (ports.LeaseFence, error) {
	if key.HolderID == (work.ID{}) {
		return ports.LeaseFence{}, errcode.WORK001
	}
	var fence ports.LeaseFence
	var held bool
	err := store.inWorkerTx(ctx, key.OrganizationID, func(tx pgx.Tx, q *sqlgen.Queries) error {
		if _, err := store.lockOperation(ctx, q, key); err != nil {
			return err
		}
		source, err := loadDockerStepWithSecretDelivery(ctx, tx, key)
		if err != nil {
			return err
		}
		if err := bindDockerStep(ctx, tx, key, &source, approved, discard); err != nil {
			return err
		}
		raw, digest, err := input(source)
		if err != nil {
			return err
		}
		if err := insertDockerStep(ctx, q, key, source, digest); err != nil {
			return err
		}
		fence, err = store.acquireDockerStep(ctx, tx, q, key)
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
		return store.insertDockerIntent(ctx, tx, fence, source, raw)
	})
	if err == nil && held {
		err = errcode.WORK002
	}
	return fence, err
}

// DockerStepSource reads the approved description of a step without leasing it.
func (store *Store) DockerStepSource(ctx context.Context, key ports.StepKey) (DockerStep, error) {
	var source DockerStep
	err := store.inWorkerTx(ctx, key.OrganizationID, func(tx pgx.Tx, _ *sqlgen.Queries) error {
		var err error
		source, err = loadDockerStep(ctx, tx, key)
		return err
	})
	return source, err
}

func insertDockerStep(ctx context.Context, q *sqlgen.Queries, key ports.StepKey, source DockerStep, digest work.Digest) error {
	return databaseError("could not materialize worker step", q.InsertWorkStep(ctx, sqlgen.InsertWorkStepParams{
		OrgID: postgresID(key.OrganizationID), OperationID: postgresID(ports.ID(key.OperationID)), StepNo: signedStepNumber(uint32(key.Step)),
		Digest: digest[:], TargetID: postgresID(source.Target), AgentID: postgresID(source.Agent),
	}))
}

func loadDockerStep(ctx context.Context, tx pgx.Tx, key ports.StepKey) (DockerStep, error) {
	var input DockerStep
	var project, env, app, service, revision, placement, assignment, target, agent, resource, server pgtype.UUID
	var digest, pullKey []byte
	var pullVersion, pullSecret pgtype.UUID
	var slot, port int32
	var policy, generation, enrollment, ordinal int64
	var stage, minReady, drain, routes, replicas int32
	var shift dockerRouteShiftFields
	var logicalStep int32
	rows, err := tx.Query(ctx, dockerStepInput, postgresID(key.OrganizationID), postgresID(ports.ID(key.OperationID)), signedStepGeneration(uint64(key.TrustGeneration)), signedStepNumber(uint32(key.Step)))
	if err != nil {
		return input, databaseError("could not load planned worker step", err)
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return input, databaseError("could not load planned worker step", err)
		}
		return input, errcode.WORK001
	}
	if err := rows.Scan(&project, &env, &app, &service, &revision, &placement, &assignment, &target, &agent, &server, &slot, &port, &input.Repository,
		&digest, &policy, &generation, &enrollment, &resource, &ordinal, &input.Lifecycle, &stage, &minReady, &drain, &routes,
		&input.HasShift, &shift.ID, &shift.Group, &shift.Target, &shift.Agent, &shift.Generation, &shift.Enrollment, &shift.Host, &shift.Profile,
		&shift.Step, &logicalStep, &pullVersion, &pullSecret, &input.PullDelivery, &pullKey, &replicas); err != nil {
		return input, databaseError("could not read planned worker step", err)
	}
	if rows.Next() || len(digest) != 32 || port <= 0 || port > 65535 {
		return input, errcode.WORK001
	}
	input.Project, input.Environment, input.Application, input.Service = project.Bytes, env.Bytes, app.Bytes, service.Bytes
	input.Revision, input.Placement, input.Assignment, input.Target, input.Agent = revision.Bytes, placement.Bytes, assignment.Bytes, target.Bytes, agent.Bytes
	input.Slot, input.Port, input.ImageDigest = unsignedStepNumber(slot), unsignedStepNumber(port), work.Digest(digest)
	input.Resource, input.Server, input.RestartOrdinal = resource.Bytes, server.Bytes, unsignedCounter(ordinal)
	input.Policy, input.Generation, input.Enrollment = unsignedCounter(policy), unsignedCounter(generation), unsignedCounter(enrollment)
	input.Shift = shift.shift()
	input.PullVersion, input.PullSecret, input.PullKey = pullVersion.Bytes, pullSecret.Bytes, digestValue(pullKey)
	input.LogicalStep = work.StepNumber(unsignedStepNumber(logicalStep))
	input.Stage, input.Routes = RolloutStage(unsignedStepNumber(stage)), unsignedStepNumber(routes)
	input.Replicas = unsignedStepNumber(replicas)
	if input.Slot == 0 || input.Replicas == 0 || input.Slot > input.Replicas {
		return input, errcode.WORK001
	}
	if input.Limits, err = rolloutLimits(minReady, drain, releases.MaxDrainTimeout); err != nil {
		return input, err
	}
	err = finishDockerStepSecrets(ctx, tx, key, rows, &input)
	return input, err
}

func (store *Store) insertDockerIntent(ctx context.Context, tx pgx.Tx, fence ports.LeaseFence, source DockerStep, raw []byte) error {
	key := fence.Key
	if err := lockTransitionResource(ctx, tx, key.OrganizationID, source.Target, source.Resource); err != nil {
		return err
	}
	action, err := source.action()
	if err != nil {
		return err
	}
	var resourceFence int64
	role := "workload"
	if source.Stage == StageShift {
		role = "edge"
	}
	if handled, err := insertHeldRetryIntent(ctx, tx, fence, stepIntent{Target: source.Target, Agent: source.Agent,
		Resource: source.Resource, Generation: source.Generation, Policy: source.Policy,
		Enrollment: source.Enrollment, Role: role, Action: action}, raw); handled || err != nil {
		return err
	}
	// A lifecycle step takes over the fence once the work that held it has ended or was never sent.
	err = tx.QueryRow(ctx, `
INSERT INTO resource_fences (org_id, target_id, resource_id, resource_generation, fence_token, work_digest)
VALUES ($1,$2,$3,$4,1,$5)
ON CONFLICT (org_id, target_id, resource_id) DO UPDATE
SET resource_generation = excluded.resource_generation, fence_token = resource_fences.fence_token + 1, work_digest = excluded.work_digest
WHERE resource_fences.resource_generation < excluded.resource_generation
   OR (resource_fences.resource_generation = excluded.resource_generation
       AND resource_fences.work_digest = excluded.work_digest
       AND EXISTS (
           SELECT FROM step_signing_intents AS prior
           WHERE (prior.org_id, prior.operation_id, prior.step_no, prior.attempt) = ($1,$6,$7,$8-1)
             AND prior.resource_fence = resource_fences.fence_token AND prior.work_digest = excluded.work_digest
       ))
   OR ($9::boolean AND $8::integer = 1 AND resource_fences.resource_generation = excluded.resource_generation
       AND EXISTS (
           SELECT FROM step_signing_intents AS prior
           WHERE (prior.org_id, prior.target_id, prior.resource_id) = ($1, $2, $3)
             AND prior.resource_fence = resource_fences.fence_token AND prior.work_digest = resource_fences.work_digest
             AND prior.agent_id = $10
             AND (EXISTS (
                     SELECT FROM work_receipts AS receipt
                     WHERE (receipt.org_id, receipt.operation_id, receipt.step_no, receipt.sequence_no)
                         = (prior.org_id, prior.operation_id, prior.step_no, prior.sequence_no)
                       AND receipt.phase IN ('Completed', 'Rejected'))
                  OR (prior.expires_at < statement_timestamp() AND NOT EXISTS (
                     SELECT FROM signed_envelopes AS sent
                     WHERE (sent.org_id, sent.operation_id, sent.step_no, sent.sequence_no)
                         = (prior.org_id, prior.operation_id, prior.step_no, prior.sequence_no)))
                  OR (prior.authorized_action = 'DeliverSecret' AND prior.delivery_purpose IN ('runtime', 'registry-pull')
                      AND ((NOT EXISTS (SELECT FROM work_receipts AS report
                              WHERE (report.org_id, report.operation_id, report.step_no, report.sequence_no)
                                  = (prior.org_id, prior.operation_id, prior.step_no, prior.sequence_no))
                            AND EXISTS (SELECT FROM agent_progress_checkpoints AS checkpoint
                              WHERE (checkpoint.org_id, checkpoint.agent_id, checkpoint.trust_generation, checkpoint.enrollment_generation)
                                  = (prior.org_id, prior.agent_id, prior.trust_generation, prior.enrollment_generation)
                                AND checkpoint.journal_proven_at > prior.expires_at + interval '5 seconds'))
                           -- A delivery settled as superseded, e.g. accepted only in an ended session.
                           OR (EXISTS (SELECT FROM operation_steps AS settled
                                  WHERE (settled.org_id, settled.operation_id, settled.step_no, settled.attempt)
                                      = (prior.org_id, prior.operation_id, prior.step_no, prior.attempt)
                                    AND settled.completed_at IS NOT NULL)
                               AND NOT EXISTS (SELECT FROM work_receipts AS outcome
                                  WHERE (outcome.org_id, outcome.operation_id, outcome.step_no) = (prior.org_id, prior.operation_id, prior.step_no)
                                    AND outcome.phase IN ('Completed', 'Rejected'))))))
       ))
RETURNING fence_token::bigint`, postgresID(key.OrganizationID), postgresID(source.Target), postgresID(source.Resource),
		signedStepGeneration(source.Generation), fence.WorkDigest[:], postgresID(ports.ID(key.OperationID)),
		signedStepNumber(uint32(key.Step)), signedStepNumber(fence.Attempt), source.Lifecycle,
		postgresID(source.Agent)).Scan(&resourceFence)
	if errors.Is(err, pgx.ErrNoRows) {
		return errcode.WORK001
	}
	if err != nil {
		return databaseError("could not claim resource fence", err)
	}
	var deliveryKey []byte
	var deliverySecret, deliveryVersion pgtype.UUID
	var deliveryPurpose pgtype.Text
	if source.PullDelivery {
		deliveryKey = source.PullKey[:]
		deliverySecret, deliveryVersion = postgresID(source.PullSecret), postgresID(source.PullVersion)
		deliveryPurpose = pgtype.Text{String: "registry-pull", Valid: true}
	}
	if delivery := source.RuntimeDelivery; delivery != (DockerSecretBinding{}) {
		deliveryKey = source.PullKey[:]
		deliverySecret, deliveryVersion = postgresID(delivery.Secret), postgresID(delivery.Ref.Version)
		deliveryPurpose = pgtype.Text{String: work.RuntimeSecretPurpose, Valid: true}
	}
	var nonce [32]byte
	rand.Read(nonce[:])
	issued := time.Now().UTC().Truncate(time.Microsecond)
	expires := min(25*time.Second, fence.ExpiresAt.Sub(issued))
	_, err = tx.Exec(ctx, `
INSERT INTO step_signing_intents (org_id, operation_id, step_no, sequence_no, attempt, target_id, agent_id, role,
 resource_id, resource_generation, resource_fence, work_digest, nonce, authorized_action, canonical_input,
 issued_at, expires_at, policy_generation, enrollment_generation, trust_generation, lease_fence,
 delivery_key_id,delivery_secret_id,delivery_secret_version_id,delivery_purpose)
VALUES ($1,$2,$3,$4,$5,$6,$7,$21,$8,$9,$10,$11,$12,$20,$13,$14,$15,$16,$17,$18,$19,$22,$23,$24,$25)`,
		postgresID(key.OrganizationID), postgresID(ports.ID(key.OperationID)), signedStepNumber(uint32(key.Step)), signedStepGeneration(uint64(fence.Attempt)), signedStepNumber(fence.Attempt),
		postgresID(source.Target), postgresID(source.Agent), postgresID(source.Resource), signedStepGeneration(source.Generation),
		resourceFence, fence.WorkDigest[:], nonce[:], raw, issued, issued.Add(expires), signedStepGeneration(source.Policy), signedStepGeneration(source.Enrollment),
		signedStepGeneration(uint64(key.TrustGeneration)), signedStepGeneration(uint64(fence.Token)), action, role, deliveryKey, deliverySecret, deliveryVersion, deliveryPurpose)
	return databaseError("could not record proposed work intent", err)
}

func (store *Store) LiveDockerStep(ctx context.Context, key ports.StepKey) (ports.LeaseFence, error) {
	var result ports.LeaseFence
	err := store.inWorkerTx(ctx, key.OrganizationID, func(_ pgx.Tx, q *sqlgen.Queries) error {
		step, err := store.lockStep(ctx, q, key)
		if err != nil {
			return err
		}
		if !step.LeaseLive || !step.IntentExists || !step.LeaseHolder.Valid || step.LeaseHolder.Bytes != key.HolderID {
			return ErrLeaseBusy
		}
		result = ports.LeaseFence{Key: key, Token: work.ResourceFence(unsignedCounter(step.LeaseFence)), Attempt: unsignedStepNumber(step.Attempt),
			ExpiresAt: step.LeaseExpiresAt.Time, WorkDigest: work.Digest(step.WorkDigest)}
		return nil
	})
	return result, err
}

// ProposeDockerStep binds a previously approved step lease to its immutable input.
func (store *Store) ProposeDockerStep(ctx context.Context, ref ports.ApprovedStepRef, scope model.ScopeRef,
	input func(DockerStep) ([]byte, work.Digest, error)) error {
	key, fence := ref.Key, ref.Fence
	if key != fence.Key || fence.Attempt == 0 || key.OrganizationID != scope.OrganizationID ||
		scope.InstallationID != store.installation {
		return errcode.WORK001
	}
	return store.inWorkerTx(ctx, key.OrganizationID, func(tx pgx.Tx, q *sqlgen.Queries) error {
		return store.proposeDockerStep(ctx, tx, q, fence, scope, input)
	})
}

func (store *Store) proposeDockerStep(ctx context.Context, tx pgx.Tx, q *sqlgen.Queries, fence ports.LeaseFence,
	scope model.ScopeRef, input func(DockerStep) ([]byte, work.Digest, error)) error {
	key := fence.Key
	if _, err := store.lockOperation(ctx, q, key); err != nil {
		return err
	}
	step, err := store.lockStep(ctx, q, key)
	if err != nil {
		return err
	}
	if !matchesDockerStepLease(step, fence) {
		return ErrFenceLost
	}
	source, err := loadDockerStep(ctx, tx, key)
	if err != nil {
		return err
	}
	if source.Agent != step.AgentID.Bytes || source.Target != step.TargetID.Bytes ||
		(scope.ProjectID != (work.ID{}) && scope.ProjectID != source.Project) ||
		(scope.EnvironmentID != (work.ID{}) && scope.EnvironmentID != source.Environment) {
		return errcode.WORK001
	}
	raw, digest, err := input(source)
	if err != nil {
		return err
	}
	if digest != fence.WorkDigest {
		return errcode.WORK001
	}
	if step.IntentExists {
		return nil
	}
	return store.insertDockerIntent(ctx, tx, fence, source, raw)
}

func matchesDockerStepLease(step sqlgen.LockStepRow, fence ports.LeaseFence) bool {
	return step.LeaseLive && !step.CompletedAt.Valid && step.LeaseHolder.Valid && step.LeaseHolder.Bytes == fence.Key.HolderID &&
		unsignedStepNumber(step.Attempt) == fence.Attempt && unsignedCounter(step.LeaseFence) == uint64(fence.Token) &&
		step.LeaseExpiresAt.Time.Equal(fence.ExpiresAt) && bytes.Equal(step.WorkDigest, fence.WorkDigest[:])
}

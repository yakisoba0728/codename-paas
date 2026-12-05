-- name: HierarchyProjectNameGeneration :one
SELECT generation::bigint FROM projects WHERE org_id = sqlc.arg(org_id) AND name = sqlc.arg(name)::text;

-- name: HierarchyEnvironmentNameGeneration :one
SELECT generation::bigint FROM environments
WHERE org_id = sqlc.arg(org_id) AND project_id = sqlc.arg(project_id) AND name = sqlc.arg(name)::text;

-- name: InsertHierarchyEnvironment :exec
INSERT INTO environments (org_id, project_id, id, name, protected)
VALUES (sqlc.arg(org_id), sqlc.arg(project_id), sqlc.arg(id), sqlc.arg(name)::text, sqlc.arg(protected));

-- name: UpdateHierarchyEnvironmentPolicy :execrows
UPDATE environments
SET protected = sqlc.arg(protected), mutable_keys = sqlc.arg(mutable_keys),
    confirmation_risks = sqlc.arg(confirmation_risks)::text[]::risk[],
    generation = generation + 1, policy_generation = policy_generation + 1, updated_at = clock_timestamp()
WHERE org_id = sqlc.arg(org_id) AND project_id = sqlc.arg(project_id) AND id = sqlc.arg(id)
AND generation = sqlc.arg(generation)::bigint;

-- name: ReadHierarchyPlanApplication :one
SELECT a.name::text AS name, a.generation::bigint AS generation, a.spec, a.archived_at,
    (EXISTS (SELECT FROM releases r WHERE r.org_id = a.org_id AND r.application_id = a.id)
      OR EXISTS (SELECT FROM assignments s WHERE s.org_id = a.org_id AND s.application_id = a.id AND s.retired_at IS NULL)
      OR EXISTS (SELECT FROM routes r WHERE r.org_id = a.org_id AND r.application_id = a.id)) AS deployed
FROM applications a
WHERE a.org_id = sqlc.arg(org_id) AND a.project_id = sqlc.arg(project_id)
AND a.environment_id = sqlc.arg(environment_id) AND a.id = sqlc.arg(app_id);

-- name: ArchiveHierarchyApplication :execrows
UPDATE applications SET archived_at = clock_timestamp(), generation = generation + 1,
    resource_version = resource_version + 1, updated_at = clock_timestamp()
WHERE org_id = sqlc.arg(org_id) AND id = sqlc.arg(app_id) AND generation = sqlc.arg(generation)::bigint AND archived_at IS NULL;

-- name: ReadHierarchyScalePlacement :one
SELECT p.name::text AS name, p.generation::bigint AS generation, p.desired_replicas, p.group_id,
    p.server_pin, g.runtime::text
FROM placements p
JOIN placement_groups g ON g.org_id = p.org_id AND g.id = p.group_id
WHERE p.org_id = sqlc.arg(org_id) AND p.application_id = sqlc.arg(app_id) AND p.id = sqlc.arg(placement_id);

-- name: UpdateHierarchyScalePlacement :execrows
UPDATE placements
SET desired_replicas = sqlc.arg(replicas), generation = generation + 1
WHERE org_id = sqlc.arg(org_id) AND application_id = sqlc.arg(app_id) AND id = sqlc.arg(placement_id);

-- name: UpdateScaledApplication :execrows
UPDATE applications SET spec = sqlc.arg(spec), spec_digest = sqlc.arg(spec_digest), generation = generation + 1,
    resource_version = resource_version + 1, updated_at = clock_timestamp()
WHERE org_id = sqlc.arg(org_id) AND id = sqlc.arg(app_id) AND generation = sqlc.arg(generation)::bigint AND archived_at IS NULL;

-- name: LockHierarchyCancelTarget :one
SELECT o.phase, o.subject_id, o.subject_kind, o.cancel_requested_at, o.finished_at,
       (EXISTS (SELECT FROM operation_steps s WHERE s.org_id = o.org_id AND s.operation_id = o.id AND s.attempt > 0)
        OR EXISTS (SELECT FROM release_command_runs c WHERE c.org_id = o.org_id AND c.operation_id = o.id)
        OR EXISTS (SELECT FROM release_target_states t WHERE t.org_id = o.org_id AND t.release_id = o.release_id)) AS started,
       EXISTS (SELECT FROM release_command_runs c WHERE c.org_id = o.org_id AND c.operation_id = o.id) AS release_command,
       EXISTS (
           SELECT FROM release_placements rp
           JOIN placements p ON p.org_id = rp.org_id AND p.id = rp.placement_id
           JOIN services s ON s.org_id = p.org_id AND s.id = p.service_id
           WHERE rp.org_id = o.org_id AND rp.release_id = o.release_id AND s.availability = 'stateful'
             AND (o.phase IN ('Prepare', 'Verify', 'Shift', 'Drain') OR EXISTS (
                 SELECT FROM operation_steps step WHERE step.org_id = o.org_id AND step.operation_id = o.id AND step.attempt > 0))
       ) AS data_stage
FROM operations o
WHERE o.org_id = sqlc.arg(org_id) AND o.id = sqlc.arg(id)
AND o.project_id IS NOT DISTINCT FROM sqlc.narg(project_id)::uuid
AND o.environment_id IS NOT DISTINCT FROM sqlc.narg(environment_id)::uuid
FOR UPDATE;

-- name: RequestHierarchyCancellation :execrows
UPDATE operations SET cancel_requested_at = clock_timestamp()
WHERE org_id = sqlc.arg(org_id) AND id = sqlc.arg(id)
AND phase NOT IN ('Held', 'Cancelling') AND cancel_requested_at IS NULL AND finished_at IS NULL;

-- name: SetOrganizationAI :one
UPDATE organizations SET ai_write_disabled = sqlc.arg(disabled),
    updated_at = clock_timestamp()
WHERE id = sqlc.arg(org_id) AND policy_generation = sqlc.arg(base_generation)::bigint
RETURNING policy_generation::bigint;

-- name: LockOrganizationForApply :one
SELECT id FROM organizations WHERE id = $1 FOR NO KEY UPDATE;

-- name: StaleDisabledAIPlans :exec
WITH closed AS (
    UPDATE change_plans p
    SET phase = 'Stale', stale_reason = 'ai-disabled', stale_at = clock_timestamp()
    WHERE p.org_id = sqlc.arg(org_id) AND p.actor_kind = 'ai' AND phase IN ('Planned', 'AwaitingApproval', 'Ready')
    RETURNING p.org_id, p.id
)
DELETE FROM pending_ai_approval_slots slot USING closed
WHERE slot.org_id = closed.org_id AND slot.plan_id = closed.id;

-- name: RequestDisabledAICancellation :exec
UPDATE operations AS o SET cancel_requested_at = clock_timestamp()
FROM api_tokens t
WHERE o.org_id = sqlc.arg(org_id) AND t.org_id = o.org_id AND t.id = o.actor_id AND t.kind = 'ai'
AND o.authority = 'managed' AND o.phase <> 'Held' AND o.finished_at IS NULL AND o.cancel_requested_at IS NULL;

-- name: ReadOrganizationAIReplay :one
SELECT input_fingerprint::bytea, result_generation::bigint
FROM decision_replays WHERE org_id = sqlc.arg(org_id) AND actor_id = sqlc.arg(actor_id)
AND action = sqlc.arg(action) AND key_mac = sqlc.arg(key_mac) AND expires_at > clock_timestamp();

-- name: RecordOrganizationAIReplay :exec
INSERT INTO decision_replays (org_id, actor_id, action, key_mac, input_fingerprint, result_ref, result_generation, expires_at)
VALUES (sqlc.arg(org_id), sqlc.arg(actor_id), sqlc.arg(action), sqlc.arg(key_mac), sqlc.arg(input_fingerprint),
        sqlc.arg(org_id), sqlc.arg(result_generation), clock_timestamp() + interval '1 day')
ON CONFLICT (org_id, actor_id, action, key_mac) DO UPDATE
SET input_fingerprint = excluded.input_fingerprint, result_generation = excluded.result_generation,
    created_at = excluded.created_at, expires_at = excluded.expires_at;

-- name: LoadScopedHeldDeployment :one
SELECT op.id, op.plan_id, op.subject_id, op.project_id, op.environment_id,
    op.policy_generation::bigint AS accepted_policy, env.policy_generation::bigint AS current_policy,
    op.phase, op.reason, op.action, op.release_id, org.ai_write_disabled, plan.actor_kind, plan.sanitized_diff, plan.typed_input,
    EXISTS (SELECT FROM operation_authorizations a
        LEFT JOIN users u ON u.id = a.principal_user_id
        LEFT JOIN memberships m ON m.org_id = a.org_id AND m.user_id = a.principal_user_id
        LEFT JOIN human_sessions s ON s.id = a.principal_session_id
        LEFT JOIN api_tokens token ON token.org_id = a.org_id AND token.id = a.principal_token_id
        WHERE a.org_id = op.org_id AND a.operation_id = op.id AND a.authority = 'managed' AND
        (u.id IS NULL OR u.disabled_at IS NOT NULL OR m.user_id IS NULL OR m.revoked_at IS NOT NULL OR
         (a.principal_session_id IS NOT NULL AND s.id IS NULL) OR (a.principal_token_id IS NOT NULL AND token.id IS NULL) OR
         s.revoked_at IS NOT NULL OR token.revoked_at IS NOT NULL OR
         coalesce(s.credential_generation, token.credential_generation, u.credential_generation) <> u.credential_generation)) AS principal_revoked,
    EXISTS (SELECT FROM approvals a WHERE (a.org_id, a.plan_id, a.plan_digest) = (plan.org_id, plan.id, plan.plan_digest)
        AND a.phase = 'Consumed') AS approval_consumed,
    (plan.phase = 'Applied' AND plan.plan_digest = op.plan_digest)::boolean AS applied_review
FROM operations op
JOIN change_plans plan ON plan.org_id = op.org_id AND plan.id = op.plan_id
JOIN environments env ON env.org_id = op.org_id AND env.project_id = op.project_id AND env.id = op.environment_id
JOIN organizations org ON org.id = op.org_id
WHERE op.org_id = $1 AND op.id = $2 AND org.installation_id = $3
  AND op.project_id = $4 AND op.environment_id = $5 AND
    (op.action IN ('planResolveHeldOperation', 'planAppDeploy', 'planAppRestart') OR
        (op.action IN ('planAppScale', 'planReleaseRollback') AND op.release_id IS NOT NULL));

-- name: AppendDeploymentHold :exec
INSERT INTO domain_events (org_id,project_id,environment_id,id,event_type,source,occurred_at,payload)
VALUES ($1,$2,$3,gen_random_uuid(),'example.codename.deployment.hold',$4,clock_timestamp(),$5);

-- name: ReadDeploymentHold :one
SELECT payload FROM domain_events WHERE org_id=$1 AND project_id=$2 AND environment_id=$3 AND source=$4
    AND event_type='example.codename.deployment.hold'
ORDER BY occurred_at DESC, id DESC LIMIT 1;

-- name: ReadDeploymentRetry :one
SELECT payload FROM domain_events WHERE org_id=$1 AND project_id=$2 AND environment_id=$3 AND source=$4
    AND event_type='example.codename.deployment.retry'
ORDER BY occurred_at DESC, id DESC LIMIT 1;

-- name: AppendDeploymentRetry :exec
INSERT INTO domain_events (org_id,project_id,environment_id,id,event_type,source,occurred_at,payload)
VALUES ($1,$2,$3,gen_random_uuid(),'example.codename.deployment.retry',$4,clock_timestamp(),$5);

-- name: ReadHeldResolutionOperation :one
SELECT op.project_id, op.environment_id, op.phase, plan.typed_input
FROM operations op
JOIN change_plans plan ON plan.org_id = op.org_id AND plan.id = op.plan_id
WHERE op.org_id = $1 AND op.id = $2 AND op.action = 'planResolveHeldOperation';

-- name: HeldStepEffects :one
SELECT EXISTS (
    SELECT FROM step_signing_intents i
    WHERE i.org_id = sqlc.arg(org_id) AND i.operation_id = sqlc.arg(operation_id)
        AND i.step_no >= sqlc.arg(held_step)
)::boolean AS unconfirmed,
EXISTS (
    SELECT FROM operation_steps s
    WHERE s.org_id = sqlc.arg(org_id) AND s.operation_id = sqlc.arg(operation_id)
        AND s.step_no < sqlc.arg(held_step) AND s.completed_at IS NOT NULL
)::boolean AS earlier;

-- name: ReadHeldParentApplication :one
SELECT subject_id FROM operations
WHERE org_id = $1 AND id = $2 AND action = 'planAppDeploy' AND release_id IS NOT NULL;

-- name: ReadDeploymentPrincipal :one
SELECT a.principal_user_id
FROM operation_authorizations a
JOIN operations op ON (op.org_id, op.id) = (a.org_id, a.operation_id)
WHERE op.org_id = $1 AND op.id = $2 AND op.project_id = $3 AND op.environment_id = $4;

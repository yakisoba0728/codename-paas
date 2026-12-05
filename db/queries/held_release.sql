-- name: LoadScopedHeldDeployment :one
SELECT op.id, op.plan_id, op.subject_id, op.project_id, op.environment_id,
    op.policy_generation::bigint AS accepted_policy, greatest(org.policy_generation,env.policy_generation)::bigint AS current_policy,
    op.phase, op.reason, op.action, op.release_id, org.ai_write_disabled, plan.actor_kind, plan.sanitized_diff, plan.typed_input,
    (op.authority = 'managed' AND (
        u.id IS NULL OR u.disabled_at IS NOT NULL OR m.user_id IS NULL OR m.revoked_at IS NOT NULL OR
        CASE WHEN plan.actor_kind = 'human' THEN s.id IS NULL ELSE token.id IS NULL END OR
        s.revoked_at IS NOT NULL OR token.revoked_at IS NOT NULL OR
        coalesce(s.credential_generation, token.credential_generation, u.credential_generation) <> u.credential_generation
    ))::boolean AS principal_revoked,
    ((op.authority = 'managed' AND coalesce(s.expires_at,token.expires_at) <= statement_timestamp()) IS TRUE)::boolean AS retry_credential_expired,
    EXISTS (SELECT FROM approvals a WHERE (a.org_id, a.plan_id, a.plan_digest) = (plan.org_id, plan.id, plan.plan_digest)
        AND a.phase = 'Consumed') AS approval_consumed,
    (plan.phase = 'Applied' AND plan.plan_digest = op.plan_digest)::boolean AS applied_review
FROM operations op
JOIN change_plans plan ON plan.org_id = op.org_id AND plan.id = op.plan_id
JOIN environments env ON env.org_id = op.org_id AND env.project_id = op.project_id AND env.id = op.environment_id
JOIN organizations org ON org.id = op.org_id
LEFT JOIN human_sessions s ON plan.actor_kind = 'human' AND s.id = op.authority_ref AND s.user_id = op.actor_id
LEFT JOIN api_tokens token ON plan.actor_kind <> 'human' AND (token.org_id, token.id) = (op.org_id, op.authority_ref)
    AND token.id = op.actor_id
LEFT JOIN users u ON u.id = CASE WHEN plan.actor_kind = 'human' THEN op.actor_id ELSE token.issued_by END
LEFT JOIN memberships m ON (m.org_id, m.user_id) = (op.org_id, u.id)
WHERE op.org_id = $1 AND op.id = $2 AND org.installation_id = $3
  AND op.project_id = $4 AND op.environment_id = $5 AND
    (op.action = 'planResolveHeldOperation' OR
     (op.subject_kind = 'Application' AND op.action IN ('planAppDeploy','planAppRestart','planAppScale',
        'planReleaseRollback','planAppDelete','planSecretBind','planSpecApply')));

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
    SELECT FROM signed_envelopes e JOIN operation_steps s USING (org_id, operation_id, step_no)
    WHERE e.org_id = sqlc.arg(org_id) AND e.operation_id = sqlc.arg(operation_id)
        AND s.completed_at IS NULL
)::boolean AS unconfirmed,
EXISTS (
    SELECT FROM operation_steps s
    WHERE s.org_id = sqlc.arg(org_id) AND s.operation_id = sqlc.arg(operation_id)
        AND s.completed_at IS NOT NULL
)::boolean AS earlier;

-- name: ReadHeldParentApplication :one
SELECT subject_id FROM operations
WHERE org_id = $1 AND id = $2 AND subject_kind = 'Application'
  AND action IN ('planAppDeploy','planAppRestart','planAppScale','planReleaseRollback','planAppDelete','planSecretBind','planSpecApply');

-- name: ReadDeploymentPrincipal :one
SELECT CASE WHEN op.authority <> 'managed' THEN NULL
    WHEN plan.actor_kind = 'human' THEN op.actor_id ELSE token.issued_by END::uuid AS principal_user_id
FROM operations op
JOIN change_plans plan ON (plan.org_id, plan.id) = (op.org_id, op.plan_id)
LEFT JOIN api_tokens token ON plan.actor_kind <> 'human' AND (token.org_id, token.id) = (op.org_id, op.authority_ref)
    AND token.id = op.actor_id
WHERE op.org_id = $1 AND op.id = $2 AND op.project_id = $3 AND op.environment_id = $4;


-- name: HoldRevokedRollout :exec
UPDATE operations SET phase='Held',reason=sqlc.arg(reason),retry_at=NULL
WHERE org_id=sqlc.arg(org_id) AND id=sqlc.arg(id) AND finished_at IS NULL AND cancel_requested_at IS NULL
    AND phase IN ('Queued','Resolve','Build','Publish','Prepare','Verify','Shift','Drain','RetryWait');


-- name: HeldUnsignedBoundary :one
SELECT coalesce(min(step_no) FILTER (WHERE completed_at IS NULL),
         max(step_no)+1, sqlc.arg(first_step)::integer)::integer AS step_no
FROM operation_steps
WHERE (org_id, operation_id) = (sqlc.arg(org_id), sqlc.arg(operation_id));

-- name: HasAppliedHeldResolution :one
SELECT EXISTS (
    SELECT FROM operations o JOIN change_plans p ON (p.org_id,p.id,p.plan_digest)=(o.org_id,o.plan_id,o.plan_digest)
    WHERE (o.org_id,o.subject_id)=(sqlc.arg(org_id),sqlc.arg(parent_id))
      AND o.subject_kind='Operation' AND o.action='planResolveHeldOperation'
      AND p.phase='Applied' AND p.actor_kind='human'
      AND p.id IS DISTINCT FROM sqlc.narg(exclude_plan)::uuid
);

-- name: ReadAppliedHeldRetry :one
SELECT plan.sanitized_diff
FROM operations parent
JOIN domain_events event ON (event.org_id,event.project_id,event.environment_id)=
    (parent.org_id,parent.project_id,parent.environment_id)
JOIN operations child ON child.org_id=event.org_id AND child.id::text=event.payload->>'OperationRef'
JOIN change_plans plan ON (plan.org_id,plan.id,plan.plan_digest)=(child.org_id,child.plan_id,child.plan_digest)
JOIN step_signing_intents i ON (i.org_id,i.operation_id)=(parent.org_id,parent.id)
JOIN signed_envelopes e ON (e.org_id,e.operation_id,e.step_no,e.sequence_no)=(i.org_id,i.operation_id,i.step_no,i.sequence_no)
JOIN agents a ON (a.org_id,a.id)=(i.org_id,i.agent_id)
WHERE (parent.org_id,parent.id)=(sqlc.arg(org_id)::uuid,sqlc.arg(operation_id)::uuid)
  AND (i.step_no,i.attempt)=(sqlc.arg(step_no)::integer,sqlc.arg(attempt)::integer)
  AND (child.subject_kind,child.subject_id,child.action)=('Operation',parent.id,'planResolveHeldOperation')
  AND child.cancel_requested_at IS NULL AND child.phase IN ('Queued','Succeeded')
  AND plan.phase='Applied' AND plan.actor_kind='human' AND plan.typed_input->>'resolution'='retry'
  AND event.source=sqlc.arg(source)::text AND event.event_type='example.codename.deployment.retry'
  AND i.expires_at + interval '35 seconds' <= statement_timestamp()
  AND a.revoked_at IS NULL AND a.approved_at IS NOT NULL
  AND (a.trust_generation,a.enrollment_generation)=(i.trust_generation,i.enrollment_generation)
LIMIT 1;

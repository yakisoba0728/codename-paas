-- name: LockPlanKey :exec
SELECT pg_advisory_xact_lock(hashtextextended(sqlc.arg(lock_key)::text, 0));

-- name: LockChangePlan :one
SELECT p.id, p.project_id, p.environment_id, p.actor_id, p.actor_kind, p.action, p.subject_id,
       p.plan_digest::bytea, p.base_generation::bigint, p.base_policy_generation::bigint, p.trust_generation::bigint,
       p.risk_level, p.irreversible, p.phase, p.expires_at, p.change_count, p.typed_input, p.diff_digest::bytea,
       p.resource_fence::bigint, COALESCE(p.subject_name::text, '')::text AS subject_name
FROM change_plans p WHERE p.org_id = $1 AND p.id = $2 FOR UPDATE;

-- name: InsertChangePlan :exec
INSERT INTO change_plans (org_id,id,project_id,environment_id,actor_id,actor_kind,action,subject_kind,subject_id,
   input_digest,diff_digest,plan_digest,typed_input,sanitized_diff,base_generation,base_policy_generation,
   trust_generation,risk_level,impact,irreversible,change_count,phase,expires_at,resource_fence,subject_name,runbuild_source)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,sqlc.arg(sanitized_diff)::jsonb,$14,$15,$16,$17,sqlc.arg(impact)::text,$18,$19,$20,$21,$22,$23,sqlc.narg(runbuild_source)::jsonb);

-- name: BindObjectIndex :exec
SELECT set_config('app.lookup_id', sqlc.arg(id)::uuid::text, true);

-- name: IndexPlan :exec
INSERT INTO plan_index (id,org_id) VALUES ($1,$2);

-- name: SetPlanPhase :execrows
UPDATE change_plans SET phase = $3 WHERE org_id = $1 AND id = $2;

-- name: ConsumeChangePlan :execrows
UPDATE change_plans p SET phase = 'Applied'
WHERE p.org_id = $1 AND p.id = $2 AND p.plan_digest = $3 AND p.actor_id = $4 AND p.phase IN ('Ready','AwaitingApproval')
AND EXISTS (SELECT FROM operations o WHERE (o.org_id,o.plan_id,o.plan_digest) = (p.org_id,p.id,p.plan_digest) AND o.id = $5);

-- name: ReadPlanIdempotency :one
SELECT k.input_fingerprint::bytea, coalesce(k.plan_id,o.plan_id) AS plan_id, k.operation_id, k.expires_at
FROM idempotency_keys k LEFT JOIN operations o ON (o.org_id,o.id) = (k.org_id,k.operation_id)
WHERE k.org_id = $1 AND k.actor_id = $2 AND k.scope_digest = $3 AND k.action = $4 AND k.key_mac = $5;

-- name: PutPlanIdempotency :exec
INSERT INTO idempotency_keys (org_id,actor_id,scope_digest,action,key_mac,input_fingerprint,plan_id,operation_id,expires_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
ON CONFLICT (org_id,actor_id,scope_digest,action,key_mac) DO UPDATE
SET input_fingerprint = excluded.input_fingerprint, plan_id = excluded.plan_id,
    operation_id = excluded.operation_id, expires_at = excluded.expires_at, created_at = excluded.created_at;

-- name: ReadApprovalSlots :many
SELECT slot,plan_id FROM pending_ai_approval_slots WHERE org_id = $1 AND token_id = $2 ORDER BY slot;

-- name: InsertApprovalSlot :exec
INSERT INTO pending_ai_approval_slots (org_id,token_id,plan_id,slot) VALUES ($1,$2,$3,$4);

-- name: DeleteApprovalSlot :exec
DELETE FROM pending_ai_approval_slots WHERE org_id = $1 AND plan_id = $2;

-- name: FindPlanApproval :one
SELECT id, plan_id, plan_digest::bytea, phase, decided_by, mfa_at, mfa_challenge_id, expires_at
FROM approvals WHERE org_id = $1 AND plan_id = $2 FOR UPDATE;

-- name: InsertPlanApproval :exec
INSERT INTO approvals (org_id,id,plan_id,plan_digest,expires_at) VALUES ($1,$2,$3,$4,$5);

-- name: DecidePlanApproval :execrows
UPDATE approvals SET phase = $3, decided_at = $4, decided_by = $5, mfa_at = $4, mfa_challenge_id = $6
WHERE org_id = $1 AND plan_id = $2 AND phase = 'Pending' AND expires_at > $4;

-- name: ConsumePlanApproval :execrows
-- clock_timestamp() is the database time of the transition itself, so a lock wait inside the apply
-- transaction cannot carry the approval or its plan past expiry.
UPDATE approvals AS a SET phase = 'Consumed'
FROM change_plans AS p
WHERE a.org_id = $1 AND a.plan_id = $2 AND a.id = $3 AND a.phase = 'Approved'
    AND p.org_id = a.org_id AND p.id = a.plan_id AND p.plan_digest = a.plan_digest AND p.phase = 'Ready'
    AND a.expires_at > clock_timestamp() AND p.expires_at > clock_timestamp();

-- name: CountAIRequest :one
-- The tenant write lock serializes rollover with the other API counters.
WITH current_window AS (
    SELECT date_bin(sqlc.arg(bucket_window)::interval, statement_timestamp(), 'epoch'::timestamptz) AS starts_at
), rolled AS (
    UPDATE rate_buckets b
    SET bucket_start = m.starts_at, request_count = 1
    FROM current_window m
    WHERE b.org_id = sqlc.arg(org_id) AND b.principal_id = sqlc.arg(principal_id) AND b.purpose = sqlc.arg(purpose)
      AND b.bucket_start < m.starts_at
      AND b.bucket_start = (
          SELECT max(previous.bucket_start) FROM rate_buckets previous
          WHERE (previous.org_id, previous.principal_id, previous.purpose) = (b.org_id, b.principal_id, b.purpose)
            AND previous.bucket_start <= m.starts_at
      )
    RETURNING b.request_count
), counted AS (
    INSERT INTO rate_buckets (org_id,principal_id,purpose,bucket_start,request_count)
    SELECT sqlc.arg(org_id),sqlc.arg(principal_id),sqlc.arg(purpose),m.starts_at,1
    FROM current_window m WHERE NOT EXISTS (SELECT FROM rolled)
    ON CONFLICT (org_id,principal_id,purpose,bucket_start) DO UPDATE
    SET request_count = rate_buckets.request_count + 1
    WHERE rate_buckets.request_count < sqlc.arg(request_limit)::int
    RETURNING request_count
)
SELECT request_count FROM rolled UNION ALL SELECT request_count FROM counted;

-- name: RecordOperationAcceptance :execrows
UPDATE organizations o SET operation_acceptance_sequence = operation_acceptance_sequence + 1
WHERE o.id = $1 AND EXISTS (SELECT FROM operations op WHERE op.org_id = o.id AND op.id = $2);

-- name: ReadAcceptedOperation :one
SELECT o.id,o.plan_id,o.project_id,o.environment_id,o.action,o.phase,coalesce(o.reason,'')::text AS reason
FROM operations o WHERE o.org_id = $1 AND o.id = $2;

-- name: InsertAcceptedOperation :execrows
INSERT INTO operations (org_id,id,project_id,environment_id,plan_id,plan_digest,actor_id,subject_kind,subject_id,action,
                        scope_kind,authority,authority_ref,trust_generation,policy_generation,phase,finished_at)
SELECT p.org_id, sqlc.arg(id), p.project_id, p.environment_id, p.id, p.plan_digest, p.actor_id, p.subject_kind, p.subject_id,
       p.action, sqlc.arg(scope_kind), 'managed', sqlc.arg(authority_ref), p.trust_generation, p.base_policy_generation, sqlc.arg(phase)::operation_phase,
       CASE WHEN sqlc.arg(phase)::operation_phase = 'Succeeded' THEN clock_timestamp() ELSE NULL END
FROM change_plans p WHERE p.org_id = sqlc.arg(org_id) AND p.id = sqlc.arg(plan_id) AND p.plan_digest = sqlc.arg(plan_digest);

-- name: InsertAcceptedAuthority :execrows
INSERT INTO operation_authorizations (org_id,operation_id,policy_generation,subject_id,authorized_by,plan_digest,
    authority,principal_user_id,principal_session_id,principal_token_id)
SELECT o.org_id,o.id,o.policy_generation,o.subject_id,sqlc.arg(authorized_by),o.plan_digest,'managed',
       sqlc.arg(principal_user_id),sqlc.narg(principal_session_id),sqlc.narg(principal_token_id)
FROM operations o WHERE o.org_id = sqlc.arg(org_id) AND o.id = sqlc.arg(operation_id);

-- name: IndexOperation :exec
INSERT INTO operation_index (id,org_id) VALUES ($1,$2);

-- name: LockPlanToken :one
SELECT t.issued_by,t.project_id,t.environment_id,t.application_id,t.kind,t.scope_names,t.toolsets,coalesce(t.max_risk::text,'')::text AS max_risk,
       t.credential_generation::bigint,t.trust_generation::bigint,t.expires_at,t.revoked_at
FROM api_tokens t WHERE t.org_id = $1 AND t.id = $2 FOR SHARE;

-- name: ResolveEnvironmentProject :one
SELECT project_id FROM environments WHERE org_id = $1 AND id = $2;

-- name: ResolvePlanByDigest :one
SELECT id FROM change_plans WHERE org_id = $1 AND project_id = $2 AND environment_id = $3 AND plan_digest = $4;

-- name: CountActiveOperations :one
SELECT count(*) FROM operations WHERE org_id = $1 AND actor_id = $2 AND finished_at IS NULL;

-- name: ResolveApprovalForStepUp :one
SELECT a.plan_id, a.plan_digest::bytea
FROM approvals a JOIN change_plans p ON (p.org_id,p.id) = (a.org_id,a.plan_id)
WHERE a.org_id = $1 AND a.id = $2 AND p.project_id IS NOT DISTINCT FROM sqlc.narg(project_id)::uuid
  AND p.environment_id IS NOT DISTINCT FROM sqlc.narg(environment_id)::uuid
  AND (p.risk_level = 'change' OR (p.risk_level = 'sensitive' AND p.action IN ('planBackupDestination', 'planBackupPolicySet'))
      OR p.action IN ('planBuildPoolSet', 'planRegistrySet', 'planSourceConnect', 'planSecretSet', 'planSecretBind', 'planSecretRevoke')
       OR (p.risk_level = 'safe' AND p.action = 'planBackupVerify'))
  AND p.phase = 'AwaitingApproval' AND a.phase = 'Pending'
  AND NOT p.irreversible AND a.expires_at > now() AND p.expires_at > now();

-- name: ResolveOperationOrganization :one
SELECT org_id FROM operation_index WHERE id = $1;

-- name: ReadOperationDetail :one
SELECT o.id,o.plan_id,o.project_id,o.environment_id,o.action,o.phase,coalesce(o.reason,'')::text AS reason,
       o.subject_id,o.subject_kind,o.created_at,o.finished_at,o.release_id,o.failure_class,
       CASE WHEN o.subject_kind = 'Application' THEN o.subject_id
            WHEN parent.subject_kind = 'Application' THEN parent.subject_id
            ELSE NULL::uuid END::uuid AS application_id,
       coalesce(CASE WHEN o.reason = 'risk-escalated' THEN (
           SELECT a.safe_fields->>'detail' FROM audit_events a
           WHERE a.org_id = o.org_id AND a.operation_id = o.id AND a.action = 'operation.risk-escalated'
           ORDER BY a.id DESC LIMIT 1
       ) END, '')::text AS reason_detail,
       (i.issuance_lock_reason IS NOT DISTINCT FROM 'cp-history-regressed')::boolean AS history_regressed,
       coalesce((
           SELECT e.payload #>> '{data,reason}' FROM domain_events e
           WHERE e.org_id=o.org_id AND e.source='/api/v1/operations/' || o.id::text
             AND e.event_type='example.codename.operation.failed' AND o.phase='Failed'
           ORDER BY e.occurred_at DESC,e.id DESC LIMIT 1
       ), '')::text AS failure_code
FROM operations o
JOIN organizations org ON org.id = o.org_id
JOIN installations i ON i.id = org.installation_id
LEFT JOIN operations parent ON parent.org_id = o.org_id AND o.subject_kind = 'Operation'
  AND parent.id = o.subject_id AND parent.scope_key = o.scope_key
WHERE o.org_id = $1 AND o.id = $2;
-- name: PlanOrganization :one
SELECT org_id FROM plan_index WHERE id = $1;

-- name: PlanParentScope :one
SELECT project_id, environment_id FROM change_plans WHERE org_id = $1 AND id = $2 AND actor_id = $3;

-- name: PlanPresentation :one
SELECT p.subject_id, p.subject_kind, coalesce(p.subject_name::text, '')::text AS subject_name, p.stale_reason, p.stale_at, p.created_at, p.impact, p.sanitized_diff, o.id AS operation_id,
    o.release_id, a.id AS approval_id, p.typed_input
FROM change_plans p
LEFT JOIN operations o ON o.org_id = p.org_id AND o.plan_id = p.id
LEFT JOIN approvals a ON a.org_id = p.org_id AND a.plan_id = p.id
WHERE p.org_id = $1 AND p.id = $2 AND p.actor_id = $3 AND p.plan_digest = sqlc.arg(digest)::bytea;

-- name: ReadStoredReleaseReview :one
SELECT sanitized_diff FROM change_plans WHERE org_id = $1 AND id = $2;

-- name: ReadReleaseApproval :many
-- The admin gate does not depend on the approval and plan rows it authorizes.
SELECT a.id, a.plan_id, a.plan_digest::bytea, a.phase::text,
    a.decided_by, a.decided_at, a.expires_at, p.created_at, p.project_id, p.environment_id
FROM approvals a
JOIN change_plans p ON p.org_id = a.org_id AND p.id = a.plan_id
WHERE EXISTS (
        SELECT FROM memberships m
        JOIN organizations o ON o.id = m.org_id
        JOIN users u ON u.id = m.user_id
        WHERE m.user_id = sqlc.arg(actor_id)::uuid AND m.org_id = sqlc.arg(org_id)
            AND o.installation_id = sqlc.arg(installation_id)
            AND m.role = 'admin' AND m.revoked_at IS NULL AND u.disabled_at IS NULL)
    AND a.org_id = sqlc.arg(org_id)
    AND (sqlc.narg(id)::uuid IS NULL OR a.id = sqlc.narg(id))
    AND p.created_at <= sqlc.arg(as_of)
    AND (sqlc.narg(before_time)::timestamptz IS NULL OR
        (p.created_at, a.id) < (sqlc.narg(before_time), sqlc.narg(before_id)::uuid))
ORDER BY p.created_at DESC, a.id DESC LIMIT sqlc.arg(page_limit);

-- name: OwnApprovalOrganizations :many
SELECT org_id FROM memberships WHERE user_id = $1 AND role = 'admin' AND revoked_at IS NULL ORDER BY org_id;

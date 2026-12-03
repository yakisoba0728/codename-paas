-- name: LoadNotificationTest :one
SELECT o.plan_digest::bytea, o.phase, o.finished_at, o.subject_id, o.created_at, auth.principal_user_id, auth.principal_token_id,
    p.base_generation::bigint, coalesce(c.generation::bigint,0)::bigint AS current_generation,
    coalesce(c.endpoint,'')::text AS endpoint, c.credential_version_id, r.id AS secret_id,
    (auth.principal_user_id IS NOT NULL AND EXISTS (
        SELECT FROM memberships m WHERE (m.org_id,m.user_id)=(o.org_id,auth.principal_user_id)
          AND m.role='admin' AND m.revoked_at IS NULL
    ) AND (auth.principal_token_id IS NULL OR EXISTS (
        SELECT FROM api_tokens t JOIN organizations z ON z.id=t.org_id
        WHERE (t.org_id,t.id)=(o.org_id,auth.principal_token_id)
          AND t.kind='ai' AND t.project_id IS NULL AND t.environment_id IS NULL AND t.application_id IS NULL
          AND t.revoked_at IS NULL AND t.expires_at>clock_timestamp()
          AND t.trust_generation=o.trust_generation AND 'notifications:write'=ANY(t.scope_names)
          AND 'config'=ANY(t.toolsets) AND t.max_risk IN ('sensitive','destructive') AND NOT z.ai_write_disabled
    )))::boolean AS principal_valid,
    (o.policy_generation=z.policy_generation)::boolean AS policy_current
FROM operations o
JOIN change_plans p ON (p.org_id,p.id,p.plan_digest)=(o.org_id,o.plan_id,o.plan_digest)
JOIN organizations z ON z.id=o.org_id
LEFT JOIN operation_authorizations auth ON (auth.org_id,auth.operation_id)=(o.org_id,o.id)
LEFT JOIN notification_channels c ON (c.org_id,c.id)=(o.org_id,o.subject_id)
LEFT JOIN secret_versions v ON (v.org_id,v.id)=(c.org_id,c.credential_version_id)
    AND v.purpose='notification' AND v.revoked_at IS NULL
LEFT JOIN secret_refs r ON (r.org_id,r.id)=(v.org_id,v.secret_id) AND r.archived_at IS NULL AND NOT r.needs_review
WHERE o.org_id=$1 AND o.id=$2 AND o.action='planNotificationTest' AND p.phase='Applied';

-- name: BeginNotificationTestDelivery :execrows
INSERT INTO notification_deliveries (org_id,channel_id,test_operation_id,id,attempt,outcome,created_at)
VALUES ($1,$2,$3,$3,1,'pending',statement_timestamp())
ON CONFLICT DO NOTHING;

-- name: FinishNotificationTestDelivery :execrows
UPDATE notification_deliveries SET outcome=sqlc.arg(outcome)
WHERE org_id=sqlc.arg(org_id) AND test_operation_id=sqlc.arg(operation_id) AND attempt=1 AND outcome='pending';

-- name: NotificationTestPrincipalActive :one
SELECT EXISTS (SELECT FROM users u
    WHERE u.id=sqlc.arg(id) AND u.disabled_at IS NULL
      AND NOT EXISTS (SELECT FROM api_tokens t WHERE t.org_id=sqlc.arg(org_id) AND t.id=sqlc.narg(token_id)
          AND t.credential_generation<>u.credential_generation)) AS active;

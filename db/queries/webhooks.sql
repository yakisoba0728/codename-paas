-- name: ReadGitHubHook :one
SELECT org_id, source_id FROM source_hook_index WHERE hook_id = $1;

-- name: ReadGitHubWebhookSecret :one
SELECT webhook_secret_version_id FROM source_connections
WHERE org_id = $1 AND id = $2;

-- name: InsertGitHubDelivery :execrows
INSERT INTO webhook_deliveries (org_id, source_id, delivery_id, event_type, raw_body, signature_header)
SELECT o.id, sqlc.arg(source_id)::uuid, sqlc.arg(delivery_id)::uuid,
    sqlc.arg(event_type)::text, sqlc.arg(raw_body)::bytea, sqlc.arg(signature_header)::text
FROM organizations o WHERE o.id = sqlc.arg(org_id) AND o.installation_id = sqlc.arg(installation_id)
ON CONFLICT DO NOTHING;

-- name: LockGitHubDelivery :one
SELECT w.id, w.source_id, w.delivery_id, w.event_type, w.raw_body, w.body_digest::bytea,
    w.signature_header, w.received_at, s.webhook_secret_version_id, s.repository_id, s.github_installation_id, s.approved_branch
FROM webhook_deliveries w JOIN source_connections s ON s.org_id = w.org_id AND s.id = w.source_id
WHERE w.org_id = $1 AND w.processed_at IS NULL AND w.received_at <= now()
ORDER BY w.received_at, w.id
LIMIT 1 FOR UPDATE OF w SKIP LOCKED;

-- name: LockGitHubSource :exec
SELECT pg_advisory_xact_lock(hashtextextended('codename/github/' || sqlc.arg(binding)::text, 0));

-- name: FindVerifiedGitHubDuplicate :one
SELECT EXISTS (
    SELECT FROM webhook_deliveries
    WHERE org_id = $1 AND source_id = $2 AND verified
      AND (delivery_id = $3 OR body_digest = sqlc.arg(digest)::bytea)
);

-- name: SetGitHubDeliveryProcessed :execrows
UPDATE webhook_deliveries SET processed_at = now(), verified = sqlc.arg(verified)::boolean
WHERE org_id = $1 AND id = $2 AND processed_at IS NULL;

-- name: DeleteOldGitHubDeliveries :execrows
WITH expired AS (
    SELECT w.id FROM webhook_deliveries w
    WHERE w.org_id = $1 AND w.processed_at < now() - interval '7 days'
    ORDER BY w.processed_at, w.id LIMIT 100
)
DELETE FROM webhook_deliveries delivery USING expired
WHERE delivery.org_id = $1 AND delivery.id = expired.id;

-- name: ListWebhookOrganizations :many
SELECT org_id FROM dispatch_organizations
WHERE installation_id = $1
    AND (sqlc.narg(after_id)::uuid IS NULL OR org_id > sqlc.narg(after_id))
ORDER BY org_id LIMIT 100;

-- name: ConfirmWebhookOrganization :one
SELECT EXISTS (SELECT FROM organizations WHERE id = $1 AND installation_id = $2);

-- name: BeginGitHubLookup :one
INSERT INTO trigger_observation_heads (org_id, source_id, source_ref, lookup_fence_no, lookup_expires_at)
SELECT s.org_id, s.id, sqlc.arg(source_ref)::text, 1, clock_timestamp() + interval '30 seconds'
FROM source_connections s JOIN organizations o ON o.id = s.org_id
WHERE s.org_id = sqlc.arg(org_id) AND s.id = sqlc.arg(source_id)
    AND o.installation_id = sqlc.arg(installation_id)
    AND (CASE WHEN left(s.approved_branch, 11) = 'refs/heads/' THEN s.approved_branch
        ELSE 'refs/heads/' || s.approved_branch END) = sqlc.arg(source_ref)
ON CONFLICT (org_id, source_id, source_ref) DO UPDATE
SET lookup_fence_no = CASE WHEN trigger_observation_heads.lookup_expires_at > statement_timestamp()
        THEN trigger_observation_heads.lookup_fence_no ELSE trigger_observation_heads.lookup_fence_no + 1 END,
    lookup_expires_at = CASE WHEN trigger_observation_heads.lookup_expires_at > statement_timestamp()
        THEN trigger_observation_heads.lookup_expires_at ELSE clock_timestamp() + interval '30 seconds' END,
    lookup_pending = COALESCE(trigger_observation_heads.lookup_expires_at > statement_timestamp(), false)
RETURNING lookup_fence_no::bigint AS fence, lookup_expires_at, lookup_pending, coalesce(accepted_etag, '')::text AS etag;

-- name: LockGitHubHead :one
SELECT head_sha, coalesce(transition_no::bigint, 0)::bigint AS transition_no, coalesce(accepted_etag, '')::text AS etag,
    lookup_fence_no::bigint AS fence, lookup_pending,
    coalesce(lookup_expires_at > clock_timestamp(), false)::boolean AS live
FROM trigger_observation_heads h JOIN source_connections s ON (s.org_id, s.id) = (h.org_id, h.source_id)
JOIN organizations o ON o.id = h.org_id
WHERE h.org_id = $1 AND h.source_id = $2 AND h.source_ref = $3 AND o.installation_id = sqlc.arg(installation_id)::uuid
  AND (CASE WHEN left(s.approved_branch, 11) = 'refs/heads/' THEN s.approved_branch
       ELSE 'refs/heads/' || s.approved_branch END) = h.source_ref
FOR UPDATE OF h;

-- name: FinishGitHubLookup :one
UPDATE trigger_observation_heads
SET head_sha = coalesce(sqlc.narg(head_sha)::text, head_sha),
    transition_no = coalesce(sqlc.narg(transition_no)::bigint, transition_no),
    accepted_etag = CASE WHEN sqlc.narg(etag)::text IS NULL
        THEN accepted_etag ELSE nullif(sqlc.narg(etag)::text, '') END,
    lookup_fence_no = lookup_fence_no + CASE WHEN lookup_pending THEN 1 ELSE 0 END,
    lookup_expires_at = CASE WHEN lookup_pending THEN clock_timestamp() + interval '30 seconds' END,
    lookup_pending = false
WHERE org_id = $1 AND source_id = $2 AND source_ref = $3
RETURNING lookup_fence_no::bigint AS fence, lookup_expires_at, coalesce(accepted_etag, '')::text AS etag;

-- name: AdmitGitHubHead :execrows
INSERT INTO trigger_observations (org_id, id, source_id, delivery_id, source_ref, observed_sha, observed_at, transition_no)
SELECT s.org_id, sqlc.arg(observation_id)::uuid, s.id, sqlc.narg(delivery_id)::uuid,
    sqlc.arg(source_ref)::text, sqlc.arg(observed_sha)::text, clock_timestamp(), sqlc.arg(transition_no)::bigint
FROM source_connections s JOIN organizations o ON o.id = s.org_id
WHERE s.org_id = sqlc.arg(org_id) AND s.id = sqlc.arg(source_id)
    AND o.installation_id = sqlc.arg(installation_id)
    AND (CASE WHEN left(s.approved_branch, 11) = 'refs/heads/' THEN s.approved_branch
        ELSE 'refs/heads/' || s.approved_branch END) = sqlc.arg(source_ref);

-- name: ReadTriggeredApps :many
SELECT app.id, app.project_id, app.environment_id, app.generation::bigint AS generation,
    environment.policy_generation::bigint AS policy_generation, installation.trust_generation::bigint AS trust_generation
FROM applications app
JOIN environments environment ON environment.org_id = app.org_id AND environment.id = app.environment_id
JOIN organizations org ON org.id = app.org_id
JOIN installations installation ON installation.id = org.installation_id
WHERE app.org_id = $1 AND app.source_id = $2 AND app.archived_at IS NULL
    AND NOT installation.restore_locked AND NOT installation.issuance_locked AND NOT installation.upgrade_failed_locked
ORDER BY app.id LIMIT 101;

-- name: InsertTriggeredOperation :execrows
WITH op AS (
    INSERT INTO operations (org_id, id, project_id, environment_id, plan_id, plan_digest, actor_id,
        subject_kind, subject_id, action, scope_kind, authority, authority_ref, trigger_ref, trust_generation, policy_generation)
    SELECT p.org_id, sqlc.arg(operation_id)::uuid, p.project_id, p.environment_id, p.id, p.plan_digest, p.actor_id,
        p.subject_kind, p.subject_id, p.action, 'environment', 'github-trigger', trigger.id, trigger.id,
        p.trust_generation, p.base_policy_generation
    FROM change_plans p
    JOIN trigger_observations trigger ON trigger.org_id = p.org_id AND trigger.id = sqlc.arg(observation_id)::uuid
    JOIN applications app ON app.org_id = p.org_id AND app.id = p.subject_id AND app.source_id = trigger.source_id
    WHERE p.org_id = $1 AND p.id = $2 AND p.actor_kind = 'trigger' AND p.action = 'planAppDeploy'
    RETURNING org_id, id, subject_id, actor_id, policy_generation, plan_digest, authority
), write_authority AS (
    INSERT INTO operation_authorizations (org_id, operation_id, policy_generation, subject_id, authorized_by, plan_digest, authority)
    SELECT org_id, id, policy_generation, subject_id, actor_id, plan_digest, authority FROM op
)
INSERT INTO operation_index (id, org_id) SELECT id, org_id FROM op;

-- name: ReadWorkerGitHubBranches :many
SELECT s.id, s.github_installation_id, s.repository_id, s.approved_branch
FROM source_connections s JOIN organizations o ON o.id = s.org_id
JOIN secret_versions v ON (v.org_id, v.id) = (s.org_id, s.private_key_version_id)
WHERE s.org_id = $1 AND o.installation_id = $2 AND s.github_app_id = $3 AND s.private_key_version_id = $4
  AND v.revoked_at IS NULL
  AND (sqlc.narg(source_id)::uuid IS NULL OR s.id = sqlc.narg(source_id)::uuid)
ORDER BY s.id;

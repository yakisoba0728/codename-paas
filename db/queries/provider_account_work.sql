-- name: BindProviderAccountWork :execrows
INSERT INTO provider_account_work (org_id,operation_id,account_id,account_generation,credential_version_id)
SELECT o.org_id,o.id,a.id,a.generation,a.credential_version_id
FROM operations o
JOIN change_plans p ON (p.org_id,p.id,p.plan_digest)=(o.org_id,o.plan_id,o.plan_digest)
JOIN provider_accounts a ON (a.org_id,a.id)=(o.org_id,o.subject_id)
WHERE o.org_id=sqlc.arg(org_id) AND o.plan_id=sqlc.arg(plan_id)
    AND o.action='planProviderAccountConnect' AND p.phase='Applied' AND o.phase='Queued';

-- name: ReadProviderAccountWork :one
SELECT w.account_id,w.account_generation::bigint,w.credential_version_id,w.outcome,
    o.plan_digest::bytea,o.phase,o.finished_at,a.provider_type,a.provider_account_id,a.requested_zone_refs,a.requested_tags,
    v.secret_id,
    (v.id IS NOT NULL AND r.id IS NOT NULL AND a.generation=w.account_generation
     AND a.credential_version_id=w.credential_version_id
     AND o.trust_generation=sqlc.arg(trust_generation)::bigint AND i.trust_generation=o.trust_generation
     AND NOT (i.restore_locked OR i.upgrade_failed_locked OR i.issuance_locked)
     AND o.policy_generation=z.policy_generation AND o.cancel_requested_at IS NULL)::boolean AS current,
    (CASE WHEN p.actor_kind='human' THEN p.actor_id ELSE t.issued_by END)::uuid AS principal_user_id,
    t.id AS principal_token_id,
    (CASE WHEN p.actor_kind='human' THEN o.authority_ref ELSE NULL END)::uuid AS principal_session_id,
    (EXISTS (
        SELECT FROM memberships m WHERE m.org_id=o.org_id
          AND m.user_id=CASE WHEN p.actor_kind='human' THEN p.actor_id ELSE t.issued_by END
          AND m.revoked_at IS NULL AND m.role='admin'
    ) AND (p.actor_kind='human' OR (
        t.id IS NOT NULL AND t.kind='ai' AND t.project_id IS NULL AND t.environment_id IS NULL AND t.application_id IS NULL
          AND t.revoked_at IS NULL AND t.expires_at>clock_timestamp() AND t.trust_generation=o.trust_generation
          AND 'providers:write'=ANY(t.scope_names) AND 'routes'=ANY(t.toolsets) AND NOT z.ai_write_disabled
    )))::boolean AS principal_valid
FROM provider_account_work w
JOIN operations o ON (o.org_id,o.id)=(w.org_id,w.operation_id)
JOIN change_plans p ON (p.org_id,p.id,p.plan_digest)=(o.org_id,o.plan_id,o.plan_digest)
JOIN provider_accounts a ON (a.org_id,a.id)=(w.org_id,w.account_id)
JOIN organizations z ON z.id=o.org_id
JOIN installations i ON i.id=z.installation_id
LEFT JOIN api_tokens t ON t.org_id=o.org_id AND t.id=o.authority_ref AND t.id=p.actor_id AND p.actor_kind='ai'
LEFT JOIN secret_versions v ON (v.org_id,v.id,v.purpose)=(w.org_id,w.credential_version_id,a.credential_purpose) AND v.revoked_at IS NULL
LEFT JOIN secret_refs r ON (r.org_id,r.id)=(v.org_id,v.secret_id) AND r.archived_at IS NULL AND NOT r.needs_review
WHERE w.org_id=sqlc.arg(org_id) AND w.operation_id=sqlc.arg(operation_id)
    AND o.action='planProviderAccountConnect' AND p.phase='Applied' AND o.authority='managed'
    AND o.scope_kind='organization' AND (p.actor_id,p.subject_id)=(o.actor_id,w.account_id)
    AND p.base_policy_generation=o.policy_generation AND p.trust_generation=o.trust_generation
    AND o.authority_ref IS NOT NULL;

-- name: ReadProviderAccountCiphertext :one
SELECT key_id,ciphertext FROM secret_payloads
WHERE org_id=$1 AND version_id=$2 AND purpose=$3;

-- name: LockProviderAccountActivation :one
SELECT a.id FROM provider_account_work w
JOIN operations o ON (o.org_id,o.id)=(w.org_id,w.operation_id)
JOIN provider_accounts a ON (a.org_id,a.id)=(w.org_id,w.account_id)
WHERE w.org_id=$1 AND w.operation_id=$2
FOR UPDATE OF o,a;

-- name: RecordProviderAccountOutcome :execrows
UPDATE provider_account_work SET outcome=$3 WHERE org_id=$1 AND operation_id=$2 AND outcome IS NULL;

-- name: UpdateProviderAccountStatus :execrows
UPDATE provider_accounts SET scope_check_outcome=sqlc.arg(outcome), active=sqlc.arg(outcome)::text='verified',
    scope_verified_at=CASE WHEN sqlc.arg(outcome)::text='verified' THEN statement_timestamp() ELSE NULL END,
    scope_checked_at=statement_timestamp(),updated_at=statement_timestamp()
WHERE org_id=sqlc.arg(org_id) AND id=sqlc.arg(id) AND generation=sqlc.arg(generation)::bigint;

-- name: PreservesProviderAccountScope :one
SELECT NOT EXISTS (
    SELECT FROM provider_zones z WHERE z.org_id=sqlc.arg(org_id) AND z.account_id=sqlc.arg(account_id)
      AND NOT z.zone_id=ANY(sqlc.arg(approved_zones)::text[])
) AND NOT EXISTS (
    SELECT FROM provider_tailnet_tags t WHERE t.org_id=sqlc.arg(org_id) AND t.account_id=sqlc.arg(account_id)
      AND NOT t.tag=ANY(sqlc.arg(approved_tags)::text[])
) AS allowed;

-- name: PutVerifiedProviderZone :exec
INSERT INTO provider_zones(org_id,account_id,zone_id,zone_name)
VALUES (sqlc.arg(org_id),sqlc.arg(account_id),sqlc.arg(zone_id),sqlc.arg(zone_name)::text::fqdn)
ON CONFLICT (org_id,account_id,zone_id) DO UPDATE SET zone_name=excluded.zone_name;

-- name: PutVerifiedProviderTag :exec
INSERT INTO provider_tailnet_tags(org_id,account_id,tag) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING;

-- name: ProviderAccountSessionActive :one
SELECT EXISTS (SELECT FROM human_sessions s JOIN users u ON u.id=s.user_id
    WHERE s.id=sqlc.arg(session_id) AND s.user_id=sqlc.arg(user_id) AND s.revoked_at IS NULL AND u.disabled_at IS NULL
      AND s.trust_generation=sqlc.arg(trust_generation)::bigint AND s.credential_generation=u.credential_generation
      AND s.expires_at>clock_timestamp())::boolean AS active;

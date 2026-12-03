-- name: TailnetJoinAuthority :one
SELECT o.actor_id,o.phase,o.trust_generation::bigint AS trust_generation,o.policy_generation::bigint AS policy_generation,
    (p.actor_kind='human' AND p.phase='Applied' AND o.authority='managed'
        AND NOT i.restore_locked AND NOT i.upgrade_failed_locked AND NOT i.issuance_locked
        AND i.trust_generation=o.trust_generation AND z.policy_generation=o.policy_generation)::boolean AS authorized,
    m.expires_at,m.claimed_at,ad.admission_id
FROM operations o JOIN change_plans p ON (p.org_id,p.id,p.plan_digest)=(o.org_id,o.plan_id,o.plan_digest)
JOIN organizations z ON z.id=o.org_id
JOIN installations i ON i.id=z.installation_id
JOIN servers s ON (s.org_id,s.id)=(o.org_id,sqlc.arg(server_id))
LEFT JOIN tailnet_join_material m ON (m.org_id,m.operation_id,m.server_id)=(o.org_id,o.id,s.id)
LEFT JOIN tailnet_join_admissions ad ON (ad.org_id,ad.operation_id)=(o.org_id,o.id)
WHERE o.org_id=sqlc.arg(org_id) AND o.id=sqlc.arg(operation_id) AND o.action='planServerAdd' AND o.scope_kind='organization'
    AND o.subject_id=s.id AND s.network_provider='tailscale' AND s.decommissioned_at IS NULL
    AND p.typed_input #>> '{spec,network,provider}'='tailscale'
    AND s.provider_account_id::text=p.typed_input ->> 'providerAccountRef'
    AND (m.operation_id IS NULL OR m.account_id=s.provider_account_id)
    AND EXISTS (SELECT FROM memberships member
        WHERE (member.org_id,member.user_id)=(o.org_id,o.actor_id) AND member.role='admin' AND member.revoked_at IS NULL)
    AND o.cancel_requested_at IS NULL AND o.phase='Succeeded'
    AND i.id=sqlc.arg(installation_id);

-- name: AdmitTailnetJoin :execrows
INSERT INTO tailnet_join_admissions(org_id,operation_id,server_id,actor_id,admission_id,expires_at)
VALUES ($1,$2,$3,$4,$5,$6)
ON CONFLICT (org_id,operation_id) DO NOTHING;

-- name: TakeTailnetJoin :one
WITH claim AS (
    SELECT m.org_id,m.id,m.expires_at,m.token_version_id
    FROM tailnet_join_material m JOIN tailnet_join_admissions ad ON (ad.org_id,ad.operation_id,ad.server_id)=(m.org_id,m.operation_id,m.server_id)
    JOIN operations o ON (o.org_id,o.id)=(m.org_id,m.operation_id)
    JOIN change_plans p ON (p.org_id,p.id,p.plan_digest)=(o.org_id,o.plan_id,o.plan_digest)
    JOIN memberships member ON (member.org_id,member.user_id)=(m.org_id,ad.actor_id)
    JOIN organizations z ON z.id=m.org_id
    JOIN installations i ON i.id=z.installation_id
    JOIN servers s ON (s.org_id,s.id)=(m.org_id,m.server_id)
    JOIN provider_accounts a ON (a.org_id,a.id)=(m.org_id,m.account_id)
    WHERE m.org_id=sqlc.arg(org_id) AND m.operation_id=sqlc.arg(operation_id) AND ad.admission_id=sqlc.arg(admission_id)
      AND i.id=sqlc.arg(installation_id) AND m.claimed_at IS NULL AND m.expires_at>clock_timestamp() AND ad.expires_at>clock_timestamp()
      AND i.trust_generation=o.trust_generation AND z.policy_generation=o.policy_generation AND NOT i.restore_locked
      AND NOT i.upgrade_failed_locked AND NOT i.issuance_locked AND a.active AND s.decommissioned_at IS NULL AND s.network_provider='tailscale'
      AND o.actor_id=ad.actor_id AND o.cancel_requested_at IS NULL AND o.phase='Succeeded'
      AND o.action='planServerAdd' AND o.authority='managed' AND o.subject_id=s.id AND o.scope_kind='organization'
      AND p.actor_kind='human' AND p.phase='Applied' AND p.typed_input #>> '{spec,network,provider}'='tailscale'
      AND a.id=s.provider_account_id AND a.id::text=p.typed_input ->> 'providerAccountRef'
      AND member.role='admin' AND member.revoked_at IS NULL
    FOR UPDATE OF m
), taken AS (
    UPDATE tailnet_join_material m SET claimed_at=clock_timestamp()
    FROM claim WHERE (m.org_id,m.id)=(claim.org_id,claim.id) RETURNING m.org_id,m.expires_at,m.token_version_id
)
SELECT t.expires_at, v.id AS version_id,v.secret_id,sp.key_id,sp.ciphertext
FROM taken t JOIN secret_versions v ON (v.org_id,v.id)=(t.org_id,t.token_version_id) AND v.purpose='tailnet-join' AND v.revoked_at IS NULL
JOIN secret_payloads sp ON (sp.org_id,sp.version_id,sp.purpose)=(v.org_id,v.id,v.purpose);

-- name: TailnetPlanAccount :one
SELECT a.generation::bigint AS generation FROM provider_accounts a
JOIN secret_versions v ON (v.org_id,v.id)=(a.org_id,a.credential_version_id) AND v.revoked_at IS NULL
JOIN secret_refs r ON (r.org_id,r.id)=(v.org_id,v.secret_id) AND r.archived_at IS NULL AND NOT r.needs_review
WHERE a.org_id=$1 AND a.id=$2 AND a.provider_type='tailscale' AND a.active AND a.scope_verified_at IS NOT NULL
  AND EXISTS (SELECT FROM provider_tailnet_tags t WHERE (t.org_id,t.account_id)=(a.org_id,a.id) AND t.tag='tag:codename-server');

-- name: BindTailnetServerWork :execrows
INSERT INTO provider_tailnet_work(org_id,operation_id,server_id,account_id,account_generation,server_generation,material)
SELECT o.org_id,o.id,s.id,sqlc.arg(account_id),sqlc.arg(account_generation)::bigint,s.generation,sqlc.arg(material)::jsonb
FROM operations o JOIN servers s ON (s.org_id,s.id)=(o.org_id,o.subject_id)
WHERE o.org_id=sqlc.arg(org_id) AND o.id=sqlc.arg(operation_id) AND o.action='planServerAdd'
    AND o.scope_kind='organization' AND s.network_provider='tailscale' AND s.generation=1;

-- name: LoadTailnetWork :one
SELECT o.plan_digest::bytea,o.finished_at,o.phase,o.reason,w.server_id,w.account_id,w.material,a.provider_account_id,
    clock_timestamp()::timestamptz AS database_now,COALESCE(step.provider_attempt_started_at, step.tailnet_issue_started_at)::timestamptz AS attempt_started_at,(issued.operation_id IS NOT NULL)::boolean AS recorded,
    a.credential_version_id,v.secret_id,d.key_id,d.ciphertext,auth.principal_user_id,
    (o.policy_generation=z.policy_generation AND NOT i.issuance_locked AND auth.principal_user_id=o.actor_id
        AND a.active AND a.generation=w.account_generation AND s.generation=w.server_generation
        AND s.network_provider='tailscale' AND s.decommissioned_at IS NULL
        AND EXISTS (SELECT FROM memberships m WHERE (m.org_id,m.user_id)=(o.org_id,o.actor_id) AND m.revoked_at IS NULL)
        AND EXISTS (SELECT FROM provider_tailnet_tags t WHERE (t.org_id,t.account_id)=(a.org_id,a.id) AND t.tag='tag:codename-server')
        AND v.id IS NOT NULL AND r.id IS NOT NULL AND d.version_id IS NOT NULL)::boolean AS authorized
FROM provider_tailnet_work w
JOIN operations o ON (o.org_id,o.id)=(w.org_id,w.operation_id)
JOIN change_plans p ON (p.org_id,p.id,p.plan_digest)=(o.org_id,o.plan_id,o.plan_digest)
JOIN organizations z ON z.id=w.org_id
JOIN installations i ON i.id=z.installation_id
JOIN provider_accounts a ON (a.org_id,a.id)=(w.org_id,w.account_id)
JOIN servers s ON (s.org_id,s.id)=(w.org_id,w.server_id)
LEFT JOIN operation_authorizations auth ON (auth.org_id,auth.operation_id)=(o.org_id,o.id)
LEFT JOIN operation_steps step ON (step.org_id,step.operation_id)=(o.org_id,o.id) AND step.step_no=1
LEFT JOIN tailnet_join_material issued ON (issued.org_id,issued.operation_id)=(o.org_id,o.id)
LEFT JOIN secret_versions v ON (v.org_id,v.id)=(a.org_id,a.credential_version_id) AND v.revoked_at IS NULL
LEFT JOIN secret_refs r ON (r.org_id,r.id)=(v.org_id,v.secret_id) AND r.archived_at IS NULL AND NOT r.needs_review
LEFT JOIN secret_payloads d ON (d.org_id,d.version_id,d.purpose)=(v.org_id,v.id,v.purpose)
WHERE w.org_id=$1 AND w.operation_id=$2 AND o.action='planServerAdd' AND p.phase='Applied' AND p.actor_kind='human';

-- name: LockTokenScope :one
SELECT o.policy_generation::bigint, o.ai_write_disabled
FROM organizations o
WHERE o.id = sqlc.arg(org_id) AND o.installation_id = sqlc.arg(installation_id)
  AND (sqlc.narg(project_id)::uuid IS NULL OR EXISTS (
    SELECT FROM projects p WHERE p.org_id = o.id AND p.id = sqlc.narg(project_id)))
  AND (sqlc.narg(environment_id)::uuid IS NULL OR EXISTS (
    SELECT FROM environments e WHERE e.org_id = o.id AND e.project_id = sqlc.narg(project_id) AND e.id = sqlc.narg(environment_id)))
FOR SHARE;

-- name: FindTokenApplication :one
SELECT id FROM applications WHERE org_id = $1 AND project_id = $2 AND environment_id = $3 AND id = $4;

-- name: InsertAPICredential :exec
INSERT INTO api_tokens
(org_id,id,project_id,environment_id,application_id,issued_by,kind,scope_names,max_risk,toolsets,ip_allowlist,credential_generation,trust_generation,expires_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14);

-- name: IndexAPICredential :exec
INSERT INTO api_token_index (org_id, token_id, token_mac) VALUES ($1,$2,$3);

-- name: ReadAPICredential :one
SELECT t.org_id, t.id, t.project_id, t.environment_id, t.application_id, t.issued_by, t.kind, t.scope_names,
       coalesce(t.max_risk::text, '')::text AS max_risk, t.toolsets, t.ip_allowlist,
       t.credential_generation::bigint, t.trust_generation::bigint, t.expires_at, t.revoked_at
FROM api_token_index i JOIN api_tokens t ON (t.org_id,t.id) = (i.org_id,i.token_id)
WHERE i.token_mac = $1;

-- name: LockAPICredential :one
SELECT org_id,id,project_id,environment_id,issued_by,kind,expires_at,revoked_at
FROM api_tokens WHERE org_id = $1 AND id = $2 FOR UPDATE;

-- name: RevokeAPICredential :execrows
UPDATE api_tokens SET revoked_at = $3 WHERE org_id = $1 AND id = $2 AND revoked_at IS NULL;

-- name: InsertConfirmationCredential :exec
INSERT INTO confirmation_tokens
(org_id,id,project_id,environment_id,issued_by,token_mac,risk_level,max_changes,plan_id,plan_digest,trust_generation,policy_generation,expires_at,credential_generation)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14);

-- name: ReadConfirmationCredential :one
SELECT id,project_id,environment_id,issued_by,risk_level::text,max_changes,plan_id,plan_digest::bytea,
       trust_generation::bigint,policy_generation::bigint,expires_at,revoked_at,
       coalesce(credential_generation,0)::bigint AS credential_generation
FROM confirmation_tokens WHERE org_id = $1 AND token_mac = $2 FOR UPDATE;

-- name: LockConfirmationCredential :one
SELECT org_id,id,project_id,environment_id,issued_by,expires_at,revoked_at
FROM confirmation_tokens WHERE org_id = $1 AND id = $2 FOR UPDATE;

-- name: RevokeConfirmationCredential :execrows
UPDATE confirmation_tokens SET revoked_at = $3 WHERE org_id = $1 AND id = $2 AND revoked_at IS NULL;

-- name: ConsumeConfirmationCredential :execrows
INSERT INTO confirmation_consumptions (org_id,token_id,plan_id,consumed_at) VALUES ($1,$2,$3,$4)
ON CONFLICT DO NOTHING;

-- name: ReadPlanEnvironment :one
SELECT generation::bigint, policy_generation::bigint, protected, confirmation_risks::text[] AS confirmation_risks
FROM environments WHERE org_id = $1 AND project_id = $2 AND id = $3;

-- name: FindDecisionReplay :one
SELECT input_fingerprint::bytea, result_ref FROM decision_replays
WHERE org_id = $1 AND actor_id = $2 AND action = $3 AND key_mac = $4 AND expires_at > now();

-- name: RecordDecisionReplay :exec
INSERT INTO decision_replays (org_id,actor_id,action,key_mac,input_fingerprint,result_ref,expires_at)
VALUES ($1,$2,$3,$4,$5,$6,now() + interval '24 hours')
ON CONFLICT (org_id,actor_id,action,key_mac) DO UPDATE SET
    input_fingerprint = excluded.input_fingerprint, result_ref = excluded.result_ref,
    expires_at = excluded.expires_at, created_at = excluded.created_at;

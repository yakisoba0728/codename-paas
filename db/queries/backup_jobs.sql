-- name: BackupCheckpointVerifiedAt :one
SELECT verified_at FROM recovery_checkpoint_destinations WHERE installation_id = $1;

-- name: ReadBackupJobPolicy :one
SELECT p.generation::bigint AS policy_generation, p.retention_days, d.id AS destination_id,
       d.generation::bigint AS destination_generation, d.endpoint, d.bucket, d.prefix, d.credential_version_id
FROM backup_policies p JOIN backup_destinations d
  ON (d.org_id,d.installation_id,d.id) = (p.org_id,p.installation_id,p.destination_id)
WHERE p.org_id = $1 AND p.installation_id = $2 AND p.id = $3;

-- name: ReadBackupJobArtifact :one
SELECT b.policy_id, b.phase, b.encrypted_manifest_digest::bytea AS manifest_digest, b.encrypted_artifact_digest::bytea AS artifact_digest,
       b.archive_location_digest::bytea AS location_digest, b.archive_destination_id
FROM backups b WHERE b.org_id = $1 AND b.installation_id = $2 AND b.id = $3;

-- name: FindBackupJob :one
SELECT o.action, o.plan_digest::bytea, o.subject_id, p.sanitized_diff
FROM operations o JOIN change_plans p ON (p.org_id,p.id) = (o.org_id,o.plan_id)
JOIN installation_owners owner ON owner.org_id = o.org_id AND owner.installation_id = sqlc.arg(installation_id)
WHERE o.org_id = sqlc.arg(org_id) AND o.id = sqlc.arg(operation_id) AND o.action IN ('planBackupCreate','planBackupVerify')
  AND o.trust_generation = sqlc.arg(trust_generation)::bigint AND o.scope_kind = 'organization'
  AND o.authority = 'managed' AND p.action = o.action AND p.plan_digest = o.plan_digest AND p.phase = 'Applied';

-- name: CheckBackupJobAuthority :one
SELECT CASE
    WHEN org.policy_generation <> o.policy_generation THEN 'policy-changed'
    WHEN p.actor_kind = 'ai' AND org.ai_write_disabled THEN 'ai-disabled'
    WHEN EXISTS (
        SELECT FROM operation_authorizations a
        JOIN memberships m ON (m.org_id,m.user_id) = (a.org_id,a.principal_user_id)
        JOIN users u ON u.id = a.principal_user_id
        LEFT JOIN human_sessions s ON s.id = a.principal_session_id AND s.user_id = u.id
        LEFT JOIN api_tokens t ON (t.org_id,t.id,t.issued_by) = (a.org_id,a.principal_token_id,u.id)
        WHERE (a.org_id,a.operation_id) = (o.org_id,o.id) AND a.plan_digest = o.plan_digest
          AND m.revoked_at IS NULL AND u.disabled_at IS NULL
          AND (
            (p.actor_kind = 'human' AND u.id = p.actor_id AND s.revoked_at IS NULL AND s.expires_at > now()
             AND s.credential_generation = u.credential_generation AND s.trust_generation = o.trust_generation)
            OR (p.actor_kind IN ('ai','pat') AND t.kind = p.actor_kind AND t.id = p.actor_id AND t.revoked_at IS NULL
             AND t.expires_at > now() AND t.credential_generation = u.credential_generation AND t.trust_generation = o.trust_generation
             AND t.project_id IS NULL AND t.environment_id IS NULL AND t.application_id IS NULL
             AND 'backups:write' = ANY(t.scope_names)
             AND (t.kind <> 'ai' OR ('backups' = ANY(t.toolsets) AND t.max_risk >= p.risk_level)))
          )
        ) THEN ''
    ELSE 'principal-revoked' END::text AS blocked
FROM operations o
JOIN change_plans p ON (p.org_id,p.id) = (o.org_id,o.plan_id)
JOIN organizations org ON org.id = o.org_id
WHERE o.org_id = $1 AND o.id = $2;

-- name: InsertRunningBackup :execrows
INSERT INTO backups (org_id,id,installation_id,policy_id,operation_id,phase,retain_until,archive_destination_id,archive_location_digest)
VALUES ($1,$2,$3,$4,$2,'Running', clock_timestamp() + make_interval(days => sqlc.arg(retention_days)::integer), $5, sqlc.arg(location_digest)::bytea)
ON CONFLICT (org_id, operation_id) DO NOTHING;

-- name: FinishBackupArchive :execrows
UPDATE backups SET phase = sqlc.arg(phase)::text, completed_at = clock_timestamp(),
    encrypted_manifest_digest = sqlc.narg(manifest_digest)::bytea, encrypted_artifact_digest = sqlc.narg(artifact_digest)::bytea,
    object_key = sqlc.narg(object_key)::text
WHERE org_id = $1 AND installation_id = $2 AND operation_id = $3 AND phase = 'Running';

-- name: RecordBackupVerification :execrows
INSERT INTO backup_verifications (org_id,backup_id,operation_id,checked_at,observed_digest,result_code)
VALUES ($1,$2,$3, clock_timestamp(), sqlc.narg(observed_digest)::bytea, sqlc.narg(result_code)::text);

-- name: FinishBackupVerification :execrows
UPDATE backups SET phase = sqlc.arg(phase)::text,
    verified_at = CASE WHEN sqlc.arg(phase)::text = 'Verified' THEN clock_timestamp() ELSE verified_at END
WHERE org_id = $1 AND installation_id = $2 AND id = $3 AND encrypted_artifact_digest = sqlc.arg(artifact_digest)::bytea;

-- name: WriteBackupJobAudit :exec
INSERT INTO audit_events (org_id,public_id,subject_actor,operation_id,request_id,action,result,safe_fields)
SELECT o.org_id,gen_random_uuid(),o.actor_id,o.id,o.id,o.action,sqlc.arg(result)::text,sqlc.arg(safe_fields)::jsonb
FROM operations o WHERE o.org_id = $1 AND o.id = $2;

-- name: ReadBackupJobDestination :one
SELECT generation::bigint, endpoint, bucket, prefix, credential_version_id
FROM backup_destinations WHERE org_id = $1 AND installation_id = $2 AND id = $3;

-- name: ReadBackupJobPrincipal :one
SELECT principal_user_id FROM operation_authorizations WHERE org_id = $1 AND operation_id = $2 AND authority = 'managed';

-- name: ReadBackupCheckpointLocation :one
SELECT org_id, endpoint, bucket, verified_at, credential_generation::bigint AS credential_generation
FROM recovery_checkpoint_destinations WHERE installation_id = $1;

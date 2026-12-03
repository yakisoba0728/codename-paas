-- name: ReadBackups :many
SELECT b.id, b.policy_id, b.phase, b.encrypted_artifact_digest::bytea AS artifact_digest, b.completed_at, b.verified_at, o.created_at
FROM backups b
JOIN operations o ON o.org_id = b.org_id AND o.id = b.operation_id
WHERE b.org_id = sqlc.arg(org_id) AND b.installation_id = sqlc.arg(installation_id)
  AND (sqlc.narg(id)::uuid IS NULL OR b.id = sqlc.narg(id))
  AND o.created_at <= sqlc.arg(as_of)
  AND (sqlc.narg(before_id)::uuid IS NULL OR (o.created_at, b.id) < (sqlc.narg(before_time)::timestamptz, sqlc.narg(before_id)))
ORDER BY o.created_at DESC, b.id DESC LIMIT sqlc.arg(page_limit);

-- name: ReadBackupDestinations :many
SELECT id, name::text AS name, bucket, prefix, checked_at, generation::bigint
FROM backup_destinations
WHERE org_id = sqlc.arg(org_id) AND installation_id = sqlc.arg(installation_id)
  AND (sqlc.narg(id)::uuid IS NULL OR id = sqlc.narg(id))
  AND (sqlc.narg(before_id)::uuid IS NULL OR id < sqlc.narg(before_id))
ORDER BY id DESC LIMIT sqlc.arg(page_limit);

-- name: ReadBackupPolicies :many
SELECT p.id, p.name::text AS name, p.destination_id, p.schedule, p.retention_days, p.generation::bigint AS generation,
       p.created_at, p.updated_at, i.isolation_profile = 'evaluation' AS evaluation
FROM backup_policies p JOIN installations i ON i.id = p.installation_id
WHERE p.org_id = sqlc.arg(org_id) AND p.installation_id = sqlc.arg(installation_id)
  AND (sqlc.narg(id)::uuid IS NULL OR p.id = sqlc.narg(id))
  AND p.created_at <= sqlc.arg(as_of)
  AND (sqlc.narg(before_id)::uuid IS NULL OR (p.created_at, p.id) < (sqlc.narg(before_time)::timestamptz, sqlc.narg(before_id)))
ORDER BY p.created_at DESC, p.id DESC LIMIT sqlc.arg(page_limit);

-- name: ReadVolumeClaims :many
SELECT v.id, v.name::text AS name, v.server_id, v.access_mode, v.size_bytes, v.generation::bigint AS generation, v.created_at, v.updated_at
FROM volume_claims v
WHERE v.org_id = sqlc.arg(org_id) AND v.project_id = sqlc.arg(project_id) AND v.environment_id = sqlc.arg(environment_id)
  AND (sqlc.narg(id)::uuid IS NULL OR v.id = sqlc.narg(id))
  AND v.created_at <= sqlc.arg(as_of)
  AND (sqlc.narg(before_id)::uuid IS NULL OR (v.created_at, v.id) < (sqlc.narg(before_time)::timestamptz, sqlc.narg(before_id)))
ORDER BY v.created_at DESC, v.id DESC LIMIT sqlc.arg(page_limit);

-- name: BackupDestinationByName :one
SELECT id, generation::bigint, endpoint, bucket, prefix, credential_version_id
FROM backup_destinations WHERE org_id = $1 AND installation_id = $2 AND name = sqlc.arg(name)::text;

-- name: BackupDestinationForPolicy :one
SELECT id, generation::bigint, endpoint, bucket, prefix, credential_version_id, checked_at
FROM backup_destinations WHERE org_id = $1 AND installation_id = $2 AND id = $3 FOR SHARE;

-- name: BackupCredentialBindingConflict :one
SELECT EXISTS (
    SELECT FROM backup_destinations
    WHERE org_id = $1 AND credential_version_id = $2
      AND (endpoint, bucket, prefix) <> (sqlc.arg(endpoint)::text, sqlc.arg(bucket)::text, sqlc.arg(prefix)::text)
);

-- name: InsertBackupDestination :execrows
INSERT INTO backup_destinations (org_id, installation_id, id, name, endpoint, bucket, prefix, credential_version_id)
VALUES ($1, $2, $3, sqlc.arg(name)::text, $4, $5, $6, $7);

-- name: UpdateBackupDestination :execrows
UPDATE backup_destinations
SET endpoint = sqlc.arg(endpoint), bucket = sqlc.arg(bucket), prefix = sqlc.arg(prefix),
    credential_version_id = sqlc.arg(credential_version_id), generation = generation + 1
WHERE org_id = sqlc.arg(org_id) AND installation_id = sqlc.arg(installation_id)
  AND id = sqlc.arg(id) AND generation = sqlc.arg(base_generation)::bigint;

-- name: BackupPolicyByName :one
SELECT id, generation::bigint, destination_id, schedule, retention_days
FROM backup_policies WHERE org_id = $1 AND installation_id = $2 AND name = sqlc.arg(name)::text;

-- name: BackupIsolationProfile :one
SELECT isolation_profile FROM installations WHERE id = $1;

-- name: InsertBackupPolicy :execrows
INSERT INTO backup_policies (org_id, installation_id, id, name, destination_id, schedule, retention_days)
VALUES ($1, $2, $3, sqlc.arg(name)::text, $4, $5, $6);

-- name: UpdateBackupPolicy :execrows
UPDATE backup_policies
SET destination_id = sqlc.arg(destination_id), schedule = sqlc.arg(schedule),
    retention_days = sqlc.arg(retention_days), generation = generation + 1
WHERE org_id = sqlc.arg(org_id) AND installation_id = sqlc.arg(installation_id)
  AND id = sqlc.arg(id) AND generation = sqlc.arg(base_generation)::bigint;

-- name: ReadBackupProbe :one
SELECT d.endpoint, d.bucket, d.prefix, v.secret_id, v.id AS version_id, p.key_id, p.ciphertext
FROM backup_destinations d
JOIN installation_owners owner ON owner.installation_id = d.installation_id AND owner.org_id = d.org_id
JOIN secret_versions v ON v.org_id = d.org_id AND v.id = d.credential_version_id AND v.purpose = 'backup'
JOIN secret_refs r ON r.org_id = v.org_id AND r.id = v.secret_id
JOIN secret_payloads p ON p.org_id = v.org_id AND p.version_id = v.id AND p.purpose = v.purpose
WHERE d.org_id = $1 AND d.installation_id = $2 AND d.id = $3 AND d.generation = sqlc.arg(generation)::bigint
  AND v.revoked_at IS NULL AND r.archived_at IS NULL AND NOT r.needs_review
  AND r.project_id IS NULL AND r.environment_id IS NULL
FOR NO KEY UPDATE OF d;

-- name: RecordBackupDestinationProbe :one
UPDATE backup_destinations AS d
SET checked_at = GREATEST(checked_at, clock_timestamp())
WHERE d.org_id = $1 AND d.installation_id = $2 AND d.id = $3 AND d.generation = sqlc.arg(generation)::bigint
RETURNING checked_at;

-- name: BackupWritesLocked :one
SELECT (restore_locked OR upgrade_failed_locked OR issuance_lock_reason IS NOT DISTINCT FROM 'cp-history-regressed')::boolean AS locked
FROM installations WHERE id = $1;

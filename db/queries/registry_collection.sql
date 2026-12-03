-- name: ReadCollectionRepository :one
SELECT r.origin, r.repository
FROM registry_accounts r
JOIN organizations o ON o.id = r.org_id
WHERE r.org_id = $1 AND r.id = $2 AND o.installation_id = $3;

-- name: ListRegistryCollectionCandidates :many
SELECT a.digest::bytea AS digest
FROM artifact_submissions a
WHERE a.org_id = $1 AND a.registry_id = $2
GROUP BY a.digest
HAVING bool_and(a.created_at <= now() - interval '24 hours'
    AND (a.protected_until IS NULL OR a.protected_until <= now()))
    AND NOT EXISTS (
        SELECT FROM artifact_submissions ref
        JOIN revision_artifacts link ON (link.org_id, link.artifact_id) = (ref.org_id, ref.id)
        WHERE ref.org_id = $1 AND ref.registry_id = $2 AND ref.digest = a.digest
    )
ORDER BY min(a.created_at), a.digest LIMIT 100;

-- name: LockRegistryDigest :exec
SELECT lock_registry_digest(sqlc.arg(org_id)::uuid, sqlc.arg(registry_id)::uuid, sqlc.arg(digest)::bytea);

-- name: ReadRegistryCollectionState :one
SELECT
    EXISTS (SELECT FROM artifact_submissions a
        WHERE (a.org_id, a.registry_id, a.digest) = (sqlc.arg(org_id), sqlc.arg(registry_id), sqlc.arg(digest)::bytea)) AS known,
    EXISTS (SELECT FROM artifact_submissions a
        WHERE (a.org_id, a.registry_id, a.digest) = (sqlc.arg(org_id), sqlc.arg(registry_id), sqlc.arg(digest)::bytea)
        AND (a.created_at > now() - interval '24 hours' OR a.protected_until > now() OR EXISTS (
            SELECT FROM revision_artifacts link WHERE (link.org_id, link.artifact_id) = (a.org_id, a.id)
        ))) AS protected,
    EXISTS (SELECT FROM registry_collection_claims c
        WHERE (c.org_id, c.registry_id, c.digest) = (sqlc.arg(org_id), sqlc.arg(registry_id), sqlc.arg(digest)::bytea)
        AND c.deleted_at IS NOT NULL) AS deleted;

-- name: ClaimRegistryCollection :exec
INSERT INTO registry_collection_claims (org_id, registry_id, digest) VALUES ($1, $2, sqlc.arg(digest)::bytea)
ON CONFLICT (org_id, registry_id, digest) DO UPDATE SET claimed_at = clock_timestamp(), deleted_at = NULL
WHERE registry_collection_claims.deleted_at IS NOT NULL;

-- name: CompleteRegistryCollection :execrows
UPDATE registry_collection_claims SET deleted_at = clock_timestamp()
WHERE org_id = $1 AND registry_id = $2 AND digest = sqlc.arg(digest)::bytea AND deleted_at IS NULL;

-- name: RemoveCollectedArtifacts :execrows
DELETE FROM artifact_submissions
WHERE org_id = $1 AND registry_id = $2 AND digest = sqlc.arg(digest)::bytea;

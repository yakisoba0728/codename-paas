-- name: ReadSupplyBuildPools :many
SELECT p.id, p.name::text, p.architecture, p.max_concurrent, p.generation::bigint, p.created_at, p.updated_at,
       ARRAY(SELECT m.server_id FROM build_pool_members m
             WHERE (m.org_id, m.pool_id) = (p.org_id, p.id) ORDER BY m.server_id)::uuid[] AS servers
FROM build_pools p
WHERE p.org_id = sqlc.arg(org_id)
  AND (sqlc.narg(resource_id)::uuid IS NULL OR p.id = sqlc.narg(resource_id))
  AND (sqlc.narg(after_id)::uuid IS NULL OR p.id > sqlc.narg(after_id))
ORDER BY p.id LIMIT sqlc.arg(page_limit);

-- name: ReadSupplyArtifacts :many
SELECT a.id, a.digest::bytea, a.source_sha, a.platforms, a.created_at, app.name::text
FROM artifact_submissions a JOIN applications app ON (app.org_id, app.id) = (a.org_id, a.application_id)
WHERE a.org_id = sqlc.arg(org_id) AND a.project_id = sqlc.arg(project_id)
  AND a.environment_id = sqlc.arg(environment_id) AND app.archived_at IS NULL
  AND (sqlc.narg(application_id)::uuid IS NULL OR a.application_id = sqlc.narg(application_id))
  AND (sqlc.narg(resource_id)::uuid IS NULL OR a.id = sqlc.narg(resource_id))
  AND (sqlc.narg(after_id)::uuid IS NULL OR a.id > sqlc.narg(after_id))
ORDER BY a.id LIMIT sqlc.arg(page_limit);

-- name: ReadSupplyRegistries :many
SELECT r.id, r.name::text, r.origin, r.repository, r.generation::bigint
FROM registry_accounts r
WHERE r.org_id = sqlc.arg(org_id)
  AND (sqlc.narg(resource_id)::uuid IS NULL OR r.id = sqlc.narg(resource_id))
  AND (sqlc.narg(after_id)::uuid IS NULL OR r.id > sqlc.narg(after_id))
ORDER BY r.id LIMIT sqlc.arg(page_limit);

-- name: ReadSupplySources :many
SELECT s.id, s.name::text, s.repository_id, s.approved_branch, s.generation::bigint
FROM source_connections s
WHERE s.org_id = sqlc.arg(org_id)
  AND (sqlc.narg(resource_id)::uuid IS NULL OR s.id = sqlc.narg(resource_id))
  AND (sqlc.narg(after_id)::uuid IS NULL OR s.id > sqlc.narg(after_id))
ORDER BY s.id LIMIT sqlc.arg(page_limit);

-- name: FindSupplySecretScope :one
SELECT project_id, environment_id FROM secret_refs
WHERE org_id = $1 AND id = $2 AND archived_at IS NULL;

-- name: ReadSupplySecrets :many
SELECT page.id, page.project_id, page.environment_id, page.secret_key, page.generation::bigint, page.needs_review,
       summary.created_at, summary.updated_at, summary.current_version,
       ARRAY(
           SELECT DISTINCT svc.application_id
           FROM services svc JOIN applications app ON (app.org_id, app.id) = (svc.org_id, svc.application_id)
           CROSS JOIN LATERAL jsonb_each_text(svc.secret_bindings) binding
           JOIN secret_versions bound ON bound.org_id = svc.org_id AND bound.id::text = binding.value
           WHERE svc.org_id = page.org_id AND bound.secret_id = page.id AND app.archived_at IS NULL
             AND (sqlc.narg(project_id)::uuid IS NULL OR svc.project_id = sqlc.narg(project_id))
             AND (sqlc.narg(environment_id)::uuid IS NULL OR svc.environment_id = sqlc.narg(environment_id))
           ORDER BY svc.application_id LIMIT 100
       )::uuid[] AS applications
FROM (
    SELECT r.* FROM secret_refs r
    WHERE r.org_id = sqlc.arg(org_id) AND r.archived_at IS NULL
      AND (sqlc.narg(project_id)::uuid IS NULL OR r.project_id = sqlc.narg(project_id))
      AND (sqlc.narg(environment_id)::uuid IS NULL OR r.environment_id = sqlc.narg(environment_id))
      AND (sqlc.narg(resource_id)::uuid IS NULL OR r.id = sqlc.narg(resource_id))
      AND (sqlc.narg(after_id)::uuid IS NULL OR r.id > sqlc.narg(after_id))
    ORDER BY r.id LIMIT sqlc.arg(page_limit)
) page
CROSS JOIN LATERAL (
    SELECT min(v.created_at)::timestamptz AS created_at,
           max(greatest(v.created_at, v.revoked_at))::timestamptz AS updated_at,
           coalesce(max(v.version_no) FILTER (WHERE v.revoked_at IS NULL), 0)::bigint AS current_version
    FROM secret_versions v WHERE (v.org_id, v.secret_id) = (page.org_id, page.id)
) summary
ORDER BY page.id;

-- name: LockSupplyPool :one
SELECT id, generation::bigint FROM build_pools
WHERE org_id = $1 AND name = $2 FOR UPDATE;

-- name: LockSupplyBuilders :many
SELECT id, generation::bigint FROM servers
WHERE org_id = $1 AND id = ANY(sqlc.arg(server_ids)::uuid[]) AND decommissioned_at IS NULL
  AND roles = ARRAY['builder']::agent_role[] AND NOT isolation_degraded
ORDER BY id FOR SHARE;

-- name: WriteSupplyPool :execrows
INSERT INTO build_pools (org_id, id, name, architecture, max_concurrent)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (org_id, name) DO UPDATE
SET architecture = excluded.architecture, max_concurrent = excluded.max_concurrent,
    generation = build_pools.generation + 1, updated_at = now()
WHERE build_pools.id = excluded.id AND build_pools.generation = sqlc.arg(base_generation);

-- name: RemoveSupplyPoolMembers :exec
DELETE FROM build_pool_members WHERE org_id = $1 AND pool_id = $2;

-- name: AddSupplyPoolMembers :exec
INSERT INTO build_pool_members (org_id, pool_id, server_id)
SELECT $1, $2, unnest(sqlc.arg(server_ids)::uuid[]);

-- name: LockSupplyRegistry :one
SELECT id, generation::bigint AS generation, origin, repository
FROM registry_accounts WHERE org_id = $1 AND name = $2 FOR UPDATE;

-- name: SupplyRegistryInUse :one
SELECT EXISTS (
    SELECT FROM artifact_submissions a WHERE (a.org_id, a.registry_id) = (sqlc.arg(org_id), sqlc.arg(id))
    UNION ALL
    SELECT FROM applications app
    WHERE (app.org_id, app.registry_id) = (sqlc.arg(org_id), sqlc.arg(id)) AND app.archived_at IS NULL
);

-- name: LockSupplyRegistryOrigin :one
SELECT id, origin, repository, generation::bigint, pull_version_id, push_version_id
FROM registry_accounts WHERE org_id = $1 AND id = $2 FOR SHARE;

-- name: WriteSupplyRegistry :execrows
INSERT INTO registry_accounts (org_id, id, name, origin, repository, pull_version_id, push_version_id)
VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (org_id, name) DO UPDATE
SET origin = excluded.origin, repository = excluded.repository,
    pull_version_id = excluded.pull_version_id, push_version_id = excluded.push_version_id,
    generation = registry_accounts.generation + 1
WHERE registry_accounts.id = excluded.id AND registry_accounts.generation = sqlc.arg(base_generation);

-- name: LockSupplySource :one
SELECT id, generation::bigint, github_installation_id, repository_id FROM source_connections
WHERE org_id = $1 AND name = $2 FOR UPDATE;

-- name: LockSpecGitSource :one
SELECT id, name::text, github_installation_id, repository_id, approved_branch
FROM source_connections WHERE org_id = $1 AND id = $2 FOR SHARE;

-- name: SupplySourceBound :one
SELECT EXISTS (
    SELECT FROM applications app
    WHERE (app.org_id, app.source_id) = (sqlc.arg(org_id), sqlc.arg(id)) AND app.archived_at IS NULL
);

-- name: WriteSupplySource :execrows
INSERT INTO source_connections (org_id, id, name, github_app_id, github_installation_id, repository_id,
                                approved_branch, private_key_version_id, webhook_secret_version_id)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
ON CONFLICT (org_id, name) DO UPDATE
SET github_app_id = excluded.github_app_id, github_installation_id = excluded.github_installation_id,
    repository_id = excluded.repository_id, approved_branch = excluded.approved_branch,
    private_key_version_id = excluded.private_key_version_id, webhook_secret_version_id = excluded.webhook_secret_version_id,
    generation = source_connections.generation + 1
WHERE source_connections.id = excluded.id AND source_connections.generation = sqlc.arg(base_generation);

-- name: IndexSupplySourceHook :exec
INSERT INTO source_hook_index (hook_id, org_id, source_id)
VALUES (sqlc.arg(source_id), sqlc.arg(org_id), sqlc.arg(source_id))
ON CONFLICT (org_id, source_id) DO NOTHING;

-- name: LockSupplyCredential :one
SELECT v.id FROM secret_versions v JOIN secret_refs r ON (r.org_id, r.id) = (v.org_id, v.secret_id)
WHERE v.org_id = $1 AND v.id = $2 AND v.purpose = $3 AND v.revoked_at IS NULL
  AND r.project_id IS NULL AND r.archived_at IS NULL AND NOT r.needs_review
FOR SHARE OF r, v;

-- name: LockSupplyApp :one
SELECT name::text, generation::bigint, registry_id
FROM applications WHERE org_id = $1 AND project_id = $2 AND environment_id = $3 AND id = $4 AND archived_at IS NULL
FOR UPDATE;

-- name: FindSupplyAppScope :one
SELECT project_id, environment_id FROM applications
WHERE org_id = $1 AND id = $2 AND archived_at IS NULL;

-- name: FindSupplyArtifact :one
SELECT id, source_sha, platforms FROM artifact_submissions
WHERE org_id = $1 AND application_id = $2 AND registry_id = $3 AND digest = $4;

-- name: WriteSupplyArtifact :execrows
INSERT INTO artifact_submissions (org_id, project_id, environment_id, application_id, id, registry_id, digest, source_sha, platforms)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
ON CONFLICT (org_id, application_id, registry_id, digest) DO NOTHING;

-- name: LockSupplySecretByKey :one
SELECT id, generation::bigint, platform_generated, archived_at, needs_review
FROM secret_refs WHERE org_id = $1 AND project_id IS NOT DISTINCT FROM sqlc.narg(project_id)::uuid
  AND environment_id IS NOT DISTINCT FROM sqlc.narg(environment_id)::uuid AND secret_key = $2 FOR UPDATE;

-- name: LockSupplySecret :one
SELECT secret_key, project_id, environment_id, generation::bigint, platform_generated, needs_review
FROM secret_refs WHERE org_id = $1 AND id = $2 AND archived_at IS NULL FOR UPDATE;

-- name: CreateSupplySecret :execrows
INSERT INTO secret_refs (org_id, id, project_id, environment_id, secret_key, delivery_mode)
VALUES ($1, $2, $3, $4, $5, 'compat')
ON CONFLICT (org_id, project_id, environment_id, secret_key) DO NOTHING;

-- name: BumpSupplySecret :execrows
UPDATE secret_refs SET generation = generation + 1
WHERE org_id = $1 AND id = $2 AND generation = $3;

-- name: RevokeSupplyVersions :exec
UPDATE secret_versions SET revoked_at = now()
WHERE org_id = $1 AND secret_id = $2 AND revoked_at IS NULL;

-- name: ReadSupplyVersionPurpose :one
SELECT purpose FROM secret_versions
WHERE org_id = $1 AND secret_id = $2 ORDER BY version_no LIMIT 1;

-- name: ReadSupplyRuntimeVersion :one
SELECT id, revoked_at FROM secret_versions
WHERE org_id = $1 AND secret_id = $2 AND version_no = $3 AND purpose = 'runtime' FOR SHARE;

-- name: LockSupplyService :one
SELECT id, spec, secret_bindings FROM services
WHERE org_id = $1 AND application_id = $2 AND name = $3 FOR UPDATE;

-- name: WriteSupplyBinding :execrows
UPDATE services SET spec =
  jsonb_set(
    jsonb_set(spec, '{env}', coalesce(spec->'env','{}') || jsonb_build_object(sqlc.arg(secret_key)::text,
      jsonb_build_object('secretRef', sqlc.arg(secret_id)::uuid))),
    '{secretDelivery}', coalesce(spec->'secretDelivery','{}') ||
      jsonb_build_object(sqlc.arg(secret_key)::text, sqlc.arg(delivery)::text)),
  secret_bindings = secret_bindings || jsonb_build_object(sqlc.arg(secret_key)::text, sqlc.arg(version_id)::uuid)
WHERE org_id = $1 AND id = $2;

-- name: BumpSupplyApplication :execrows
UPDATE applications SET generation = generation + 1, resource_version = resource_version + 1, updated_at = now(),
  spec = sqlc.arg(app_spec)::jsonb,
  spec_digest = sqlc.arg(spec_digest)
WHERE org_id = $1 AND id = $2 AND generation = $3;

-- name: ReadSupplyAppSpec :one
SELECT spec FROM applications WHERE org_id = $1 AND id = $2;

-- name: FindSupplySecretKey :one
SELECT id FROM secret_refs
WHERE org_id = $1 AND project_id IS NOT DISTINCT FROM sqlc.narg(project_id)::uuid
  AND environment_id IS NOT DISTINCT FROM sqlc.narg(environment_id)::uuid AND secret_key = $2;

-- name: FindSupplyName :one
SELECT p.id FROM build_pools p WHERE p.org_id = sqlc.arg(org_id)::uuid AND p.name = sqlc.arg(name)::text AND sqlc.arg(action)::text = 'planBuildPoolSet'
UNION ALL
SELECT r.id FROM registry_accounts r WHERE r.org_id = sqlc.arg(org_id)::uuid AND r.name = sqlc.arg(name)::text AND sqlc.arg(action)::text = 'planRegistrySet'
UNION ALL
SELECT s.id FROM source_connections s WHERE s.org_id = sqlc.arg(org_id)::uuid AND s.name = sqlc.arg(name)::text AND sqlc.arg(action)::text = 'planSourceConnect';

-- name: SetTenantScope :exec
SELECT pg_catalog.set_config('app.org_id', sqlc.arg(org_id)::uuid::text, true),
       pg_catalog.set_config('app.subject_id', sqlc.arg(subject_id)::uuid::text, true);

-- name: BindTenantScope :exec
-- Binds the tenant and installation context in one round trip at the start of every scoped transaction.
SELECT pg_catalog.set_config('app.org_id', sqlc.arg(org_id)::uuid::text, true),
       pg_catalog.set_config('app.subject_id', sqlc.arg(subject_id)::uuid::text, true),
       pg_catalog.set_config('app.installation_id', sqlc.arg(installation_id)::uuid::text, true);

-- name: GetOrganizationName :one
SELECT name::text
FROM organizations
WHERE id = sqlc.arg(org_id);

-- name: GetProjectName :one
SELECT name::text
FROM projects
WHERE org_id = sqlc.arg(org_id) AND id = sqlc.arg(project_id);

-- name: InsertProject :exec
INSERT INTO projects (org_id, id, name)
VALUES (sqlc.arg(org_id), sqlc.arg(project_id), sqlc.arg(name)::text);

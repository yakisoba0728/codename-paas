-- name: SpecReferenceExists :one
WITH boundary AS (
    SELECT sqlc.arg(org_id)::uuid AS org_id, sqlc.arg(project_id)::uuid AS project_id,
           sqlc.arg(environment_id)::uuid AS environment_id, sqlc.arg(id)::uuid AS id
)
SELECT CASE sqlc.arg(kind)::text
WHEN 'Application' THEN EXISTS (SELECT FROM applications r,boundary b
    WHERE (r.org_id,r.project_id,r.environment_id,r.id)=(b.org_id,b.project_id,b.environment_id,b.id) AND r.archived_at IS NULL)
WHEN 'PlacementGroup' THEN EXISTS (SELECT FROM placement_group_grants r,boundary b
    WHERE (r.org_id,r.project_id,r.environment_id,r.group_id)=(b.org_id,b.project_id,b.environment_id,b.id))
WHEN 'VolumeClaim' THEN EXISTS (SELECT FROM volume_claims r,boundary b
    WHERE (r.org_id,r.project_id,r.environment_id,r.id)=(b.org_id,b.project_id,b.environment_id,b.id))
WHEN 'SecretRef' THEN EXISTS (SELECT FROM secret_refs r,boundary b WHERE (r.org_id,r.id)=(b.org_id,b.id)
    AND (r.project_id IS NULL OR r.project_id=b.project_id)
    AND (r.environment_id IS NULL OR r.environment_id=b.environment_id) AND r.archived_at IS NULL)
WHEN 'Server' THEN EXISTS (SELECT FROM servers r,boundary b WHERE (r.org_id,r.id)=(b.org_id,b.id))
WHEN 'Cluster' THEN EXISTS (SELECT FROM clusters r,boundary b WHERE (r.org_id,r.id)=(b.org_id,b.id))
WHEN 'ProviderAccount' THEN EXISTS (SELECT FROM provider_accounts r,boundary b WHERE (r.org_id,r.id)=(b.org_id,b.id) AND r.active)
WHEN 'Tunnel' THEN EXISTS (SELECT FROM tunnels r,boundary b WHERE (r.org_id,r.id)=(b.org_id,b.id) AND r.phase='Connected'
    AND EXISTS (SELECT FROM placement_group_grants g WHERE (g.org_id,g.project_id,g.environment_id,g.group_id)=(b.org_id,b.project_id,b.environment_id,r.group_id)))
ELSE false END AS visible;

-- name: SetSpecSecretReference :execrows
INSERT INTO secret_refs (org_id,project_id,environment_id,id,secret_key,delivery_mode)
VALUES (sqlc.arg(org_id),sqlc.arg(project_id),sqlc.arg(environment_id),sqlc.arg(id),sqlc.arg(secret_key),'file')
ON CONFLICT (org_id,project_id,environment_id,secret_key) DO NOTHING;

-- name: SetSpecVolumeClaim :execrows
INSERT INTO volume_claims (org_id,project_id,environment_id,id,name,server_id,size_bytes)
VALUES (sqlc.arg(org_id),sqlc.arg(project_id),sqlc.arg(environment_id),sqlc.arg(id),sqlc.arg(name)::text::dns_label,
        sqlc.arg(server_id),sqlc.arg(size_bytes))
ON CONFLICT (org_id,project_id,environment_id,name) DO UPDATE SET
    size_bytes=excluded.size_bytes, generation=volume_claims.generation+1
WHERE volume_claims.generation=sqlc.arg(base_generation)::bigint
    AND volume_claims.server_id=excluded.server_id AND volume_claims.size_bytes<=excluded.size_bytes;

-- name: SetSpecApplication :execrows
INSERT INTO applications (org_id,project_id,environment_id,id,name,spec,spec_digest)
VALUES (sqlc.arg(org_id),sqlc.arg(project_id),sqlc.arg(environment_id),sqlc.arg(id),sqlc.arg(name)::text::dns_label,
        sqlc.arg(spec)::jsonb,sha256(convert_to((sqlc.arg(spec)::jsonb)::text,'UTF8')))
ON CONFLICT (org_id,project_id,environment_id,name) DO UPDATE SET
    spec=excluded.spec,spec_digest=excluded.spec_digest,
    generation=applications.generation+1,resource_version=applications.resource_version+1,updated_at=statement_timestamp()
WHERE applications.generation=sqlc.arg(base_generation)::bigint AND applications.archived_at IS NULL;

-- name: SetSpecService :one
INSERT INTO services (org_id,project_id,environment_id,application_id,id,name,availability,spec)
VALUES (sqlc.arg(org_id),sqlc.arg(project_id),sqlc.arg(environment_id),sqlc.arg(application_id),sqlc.arg(id),
    sqlc.arg(name)::text::dns_label,sqlc.arg(availability),sqlc.arg(spec)::jsonb)
ON CONFLICT (org_id,application_id,name) DO UPDATE SET availability=excluded.availability,spec=excluded.spec
RETURNING id;

-- name: SetSpecPlacement :execrows
INSERT INTO placements (org_id,project_id,environment_id,application_id,id,service_id,group_id,name,
    desired_replicas,server_pin)
VALUES (sqlc.arg(org_id),sqlc.arg(project_id),sqlc.arg(environment_id),sqlc.arg(application_id),
    sqlc.arg(id),sqlc.arg(service_id),sqlc.arg(group_id),sqlc.arg(name)::text::dns_label,
    sqlc.arg(desired_replicas),sqlc.narg(server_pin))
ON CONFLICT (org_id,application_id,name) DO UPDATE SET service_id=excluded.service_id,
    desired_replicas=excluded.desired_replicas,server_pin=excluded.server_pin, generation=placements.generation+1
WHERE placements.group_id=excluded.group_id;

-- name: SetSpecPlacementGroup :execrows
INSERT INTO placement_groups (org_id,id,name,runtime,region,edge_server_id)
VALUES (sqlc.arg(org_id),sqlc.arg(id),sqlc.arg(name)::text::dns_label,
        sqlc.arg(runtime),sqlc.narg(region)::text::dns_label,sqlc.narg(edge_server_id))
ON CONFLICT (org_id,name) DO UPDATE SET region=excluded.region,edge_server_id=excluded.edge_server_id,
    generation=placement_groups.generation+1
WHERE placement_groups.generation=sqlc.arg(base_generation)::bigint AND placement_groups.runtime=excluded.runtime
    AND EXISTS (SELECT FROM placement_group_grants g
        WHERE (g.org_id,g.project_id,g.environment_id,g.group_id)=(placement_groups.org_id,sqlc.arg(project_id),sqlc.arg(environment_id),placement_groups.id))
    AND NOT EXISTS (SELECT FROM placement_group_grants g WHERE (g.org_id,g.group_id)=(placement_groups.org_id,placement_groups.id)
        AND (g.project_id,g.environment_id)<>(sqlc.arg(project_id),sqlc.arg(environment_id)));

-- name: GrantSpecPlacementGroup :exec
INSERT INTO placement_group_grants (org_id,project_id,environment_id,group_id)
VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING;

-- name: SetSpecPlacementGroupTarget :execrows
INSERT INTO placement_group_targets (org_id,group_id,target_id,runtime)
SELECT t.org_id,sqlc.arg(group_id),t.id,t.runtime
FROM targets t
WHERE t.org_id=sqlc.arg(org_id) AND t.runtime=sqlc.arg(runtime)
    AND coalesce(t.server_id,t.cluster_id)=sqlc.arg(reference_id)::uuid
ON CONFLICT (org_id,group_id,target_id) DO UPDATE SET runtime=excluded.runtime;

-- name: SetSpecMount :execrows
INSERT INTO service_volume_mounts (org_id,project_id,environment_id,application_id,service_id,claim_id,mount_path,read_only)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
ON CONFLICT (org_id,service_id,mount_path) DO UPDATE SET claim_id=excluded.claim_id, read_only=excluded.read_only;

-- name: ReadSpecPlacementGroupRuntime :one
SELECT g.runtime::text
FROM placement_groups g
JOIN placement_group_grants grant_scope ON grant_scope.org_id = g.org_id AND grant_scope.group_id = g.id
WHERE g.org_id = sqlc.arg(org_id) AND g.id = sqlc.arg(group_id)
    AND grant_scope.project_id = sqlc.arg(project_id) AND grant_scope.environment_id = sqlc.arg(environment_id);

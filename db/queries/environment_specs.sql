-- name: ReadEnvironmentDeclarations :many
WITH declarations AS (
    SELECT 'Application'::text AS kind, a.name::text AS name, a.id, a.generation::bigint AS generation, a.spec,
        a.registry_id, a.source_id
    FROM applications a
    WHERE (a.org_id,a.project_id,a.environment_id) = (sqlc.arg(org_id),sqlc.arg(project_id),sqlc.arg(environment_id)) AND a.archived_at IS NULL
    UNION ALL
    SELECT 'PlacementGroup', g.name::text, g.id, g.generation::bigint, jsonb_strip_nulls(jsonb_build_object(
        'runtime',g.runtime,'region',g.region,'edgeServerRef',g.edge_server_id,
        'targetRefs',coalesce((SELECT jsonb_agg(
            jsonb_build_object('kind',CASE WHEN t.server_id IS NULL THEN 'Cluster' ELSE 'Server' END,
                               'uid',coalesce(t.server_id,t.cluster_id))
            ORDER BY t.id)
            FROM placement_group_targets m JOIN targets t ON (t.org_id,t.id)=(m.org_id,m.target_id)
            WHERE (m.org_id,m.group_id)=(g.org_id,g.id)), '[]'::jsonb))), NULL, NULL
    FROM placement_groups g JOIN placement_group_grants p ON (p.org_id,p.group_id)=(g.org_id,g.id)
    WHERE (p.org_id,p.project_id,p.environment_id) = (sqlc.arg(org_id),sqlc.arg(project_id),sqlc.arg(environment_id))
    UNION ALL
    SELECT 'Route', coalesce(r.name::text,r.id::text), r.id, r.route_generation::bigint,
        jsonb_strip_nulls(jsonb_build_object('applicationRef',r.application_id,'service',s.name,
            'port',r.port_name,'host',r.host,
            'exposure',jsonb_build_object('mode',r.exposure_mode,'tunnelRef',r.tunnel_id),
            'dns',jsonb_build_object('mode',r.dns_mode,'providerAccountRef',r.account_id),
            'routing',jsonb_build_object('mode',r.routing_mode,'groupRefs',to_jsonb(ARRAY[r.selected_group_id] || ARRAY(
                SELECT rg.group_id FROM route_groups rg WHERE (rg.org_id,rg.route_id)=(r.org_id,r.id)
                AND rg.group_id<>r.selected_group_id ORDER BY rg.group_id))))), NULL, NULL
    FROM routes r JOIN services s ON (s.org_id,s.id)=(r.org_id,r.service_id)
    WHERE (r.org_id,r.project_id,r.environment_id) = (sqlc.arg(org_id),sqlc.arg(project_id),sqlc.arg(environment_id))
    UNION ALL
    SELECT 'SecretRef', s.id::text, s.id, s.generation::bigint,
        jsonb_build_object('key',s.secret_key), NULL, NULL
    FROM secret_refs s
    WHERE (s.org_id,s.project_id,s.environment_id) = (sqlc.arg(org_id),sqlc.arg(project_id),sqlc.arg(environment_id)) AND s.archived_at IS NULL
    UNION ALL
    SELECT 'VolumeClaim', v.name::text, v.id, v.generation::bigint,
        jsonb_build_object('serverRef',v.server_id,'accessMode',v.access_mode,'size',
            CASE WHEN v.size_bytes % 1099511627776 = 0 THEN (v.size_bytes / 1099511627776)::text || 'Ti'
                 WHEN v.size_bytes % 1073741824 = 0 THEN (v.size_bytes / 1073741824)::text || 'Gi'
                 WHEN v.size_bytes % 1048576 = 0 THEN (v.size_bytes / 1048576)::text || 'Mi'
            END), NULL, NULL
    FROM volume_claims v WHERE (v.org_id,v.project_id,v.environment_id) = (sqlc.arg(org_id),sqlc.arg(project_id),sqlc.arg(environment_id))
)
SELECT kind, name, id, generation, spec::jsonb, registry_id, source_id
FROM declarations
WHERE sqlc.narg(resource_keys)::text[] IS NULL OR (kind || '/' || CASE WHEN kind = 'SecretRef' THEN spec->>'key' ELSE name END) = ANY(sqlc.narg(resource_keys)::text[])
ORDER BY kind, name, id
LIMIT 51;

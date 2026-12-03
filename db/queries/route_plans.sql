-- name: RoutePlanSubject :one
SELECT r.id, coalesce(r.name::text,r.id::text)::text AS name, r.host::text AS host,
       r.route_generation::bigint AS generation,r.pending_operation_id,r.exposure_mode,r.dns_mode,r.account_id,r.selected_group_id,r.routing_mode,(cardinality(r.approved_origin_addresses)>0)::boolean AS has_origin
FROM routes r
WHERE (r.org_id,r.project_id,r.environment_id)=(sqlc.arg(org_id),sqlc.arg(project_id),sqlc.arg(environment_id))
AND (sqlc.narg(id)::uuid=r.id OR sqlc.narg(name)::text=coalesce(r.name::text,r.id::text));

-- name: RoutePlanServicePort :one
SELECT s.id
FROM services s JOIN applications a ON (a.org_id,a.id)=(s.org_id,s.application_id)
WHERE (s.org_id,s.project_id,s.environment_id,s.application_id)=(sqlc.arg(org_id),sqlc.arg(project_id),sqlc.arg(environment_id),sqlc.arg(application_id))
  AND a.archived_at IS NULL AND s.archived_at IS NULL AND s.name::text=sqlc.arg(name)
  AND s.spec->'ports' @> jsonb_build_array(jsonb_build_object('name',sqlc.arg(port)::text,'protocol','http'))
  AND NOT EXISTS (SELECT FROM unnest(sqlc.arg(groups)::uuid[]) AS requested(id)
      WHERE NOT EXISTS (SELECT FROM placements p
        WHERE p.archived_at IS NULL AND (p.org_id,p.project_id,p.environment_id,p.application_id,p.service_id,p.group_id)=
            (s.org_id,s.project_id,s.environment_id,s.application_id,s.id,requested.id)));

-- name: RoutePlanTunnel :one
SELECT t.account_id FROM tunnels t JOIN provider_accounts a ON (a.org_id,a.id)=(t.org_id,t.account_id)
WHERE t.org_id=$1 AND t.id=$2 AND t.group_id=$3 AND t.phase='Connected' AND a.active;

-- name: RoutePlanManagedZone :one
SELECT z.zone_id FROM provider_zones z JOIN provider_accounts a ON (a.org_id,a.id)=(z.org_id,z.account_id)
WHERE z.org_id=$1 AND z.account_id=$2 AND a.active AND a.provider_type='cloudflare'
AND (sqlc.arg(host)::text=z.zone_name::text OR right(sqlc.arg(host)::text,length(z.zone_name)+1)='.'||z.zone_name::text)
ORDER BY length(z.zone_name) DESC,z.zone_id LIMIT 1;

-- name: RoutePlanChallenge :one
SELECT token,expires_at FROM route_dns_challenges WHERE org_id=$1 AND host::text=$2 AND expires_at>now();

-- name: RotateRoutePlanChallenge :one
INSERT INTO route_dns_challenges(org_id,host,token,expires_at)
VALUES (sqlc.arg(org_id),sqlc.arg(host)::text::fqdn,sqlc.arg(token),now()+interval '168 hours')
ON CONFLICT (org_id,host) DO UPDATE SET token=excluded.token,issued_at=now(),expires_at=excluded.expires_at
WHERE route_dns_challenges.expires_at<=now()
RETURNING token,expires_at;

-- name: InsertApprovedRoute :execrows
INSERT INTO routes (org_id,project_id,environment_id,application_id,service_id,id,name,host,port_name,
    exposure_mode,dns_mode,routing_mode,selected_group_id,tunnel_id,account_id)
VALUES (sqlc.arg(org_id),sqlc.arg(project_id),sqlc.arg(environment_id),sqlc.arg(application_id),sqlc.arg(service_id),
    sqlc.arg(id),sqlc.arg(name)::text::dns_label,sqlc.arg(host)::text::fqdn,sqlc.arg(port_name)::text::dns_label,
    sqlc.arg(exposure_mode),sqlc.arg(dns_mode),sqlc.arg(routing_mode),sqlc.arg(selected_group_id),
    sqlc.narg(tunnel_id),sqlc.narg(account_id));

-- name: AddApprovedRouteGroup :exec
INSERT INTO route_groups (org_id,project_id,environment_id,route_id,group_id)
VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING;

-- name: StageApprovedRouteChange :execrows
UPDATE routes r SET route_generation=route_generation+1,updated_at=statement_timestamp(),
    pending_operation_id=o.id,pending_change=sqlc.arg(change_kind),
    pending_exposure_mode=sqlc.narg(exposure_mode),pending_tunnel_id=sqlc.narg(tunnel_id),
    pending_account_id=sqlc.narg(account_id)
FROM operations o
WHERE (r.org_id,r.project_id,r.environment_id)=(o.org_id,o.project_id,o.environment_id)
    AND o.org_id=sqlc.arg(org_id) AND o.plan_id=sqlc.arg(plan_id)
    AND r.id=sqlc.arg(route_id)::uuid
    AND ((o.action IN ('planRouteSet','planRouteDelete') AND o.subject_id=r.id)
        OR (o.action IN ('planSpecApply','planImportBundle') AND EXISTS (
            SELECT FROM spec_route_work w WHERE (w.org_id,w.operation_id,w.route_id,w.route_generation)=(o.org_id,o.id,r.id,r.route_generation+1))))
    AND r.route_generation=sqlc.arg(base_generation)::bigint AND r.pending_operation_id IS NULL;

-- name: ReadPlanRouteChallenge :one
SELECT (p.typed_input->'spec'->>'host')::text AS host,c.token,c.expires_at
FROM change_plans p JOIN route_dns_challenges c ON c.org_id=p.org_id AND c.host::text=p.typed_input->'spec'->>'host'
WHERE p.org_id=$1 AND p.id=$2 AND p.action='planRouteSet' AND p.phase IN ('Ready','AwaitingApproval')
    AND p.base_generation=0 AND p.typed_input->'spec'->'dns'->>'mode'='manual' AND c.expires_at>now();

-- name: LockEnvironmentConfiguration :one
SELECT generation::bigint FROM environments WHERE org_id=$1 AND project_id=$2 AND id=$3 FOR UPDATE;

-- name: ReadRouteExecutionBackends :many
SELECT DISTINCT ON (node.id) node.id,host(node.private_address)::text AS address,
       (port.value->>'port')::int AS port
FROM placements p
JOIN assignments a ON (a.org_id,a.placement_id)=(p.org_id,p.id) AND a.retired_at IS NULL
JOIN runtime_reservations reserve ON (reserve.org_id,reserve.id)=(a.org_id,a.reservation_id) AND reserve.released_at IS NULL
JOIN servers node ON (node.org_id,node.id)=(a.org_id,a.server_id)
JOIN services s ON (s.org_id,s.id)=(p.org_id,p.service_id)
JOIN LATERAL jsonb_array_elements(s.spec->'ports') AS port(value)
    ON port.value->>'name'=sqlc.arg(port_name)::text AND port.value->>'protocol'='http'
WHERE p.org_id=sqlc.arg(org_id) AND p.service_id=sqlc.arg(service_id) AND p.group_id=sqlc.arg(group_id)
    AND p.archived_at IS NULL AND s.archived_at IS NULL
    AND node.decommissioned_at IS NULL AND NOT node.isolation_degraded AND node.private_address IS NOT NULL
ORDER BY node.id
LIMIT 33;

-- name: ApplyManualEdgeRoute :execrows
UPDATE routes r SET application_id=sqlc.arg(application_id),service_id=sqlc.arg(service_id),port_name=sqlc.arg(port_name)::text::dns_label,
    route_generation=r.route_generation+1,updated_at=statement_timestamp()
FROM operations o
WHERE (r.org_id,r.project_id,r.environment_id,r.id)=(o.org_id,o.project_id,o.environment_id,o.subject_id)
  AND o.org_id=sqlc.arg(org_id) AND o.plan_id=sqlc.arg(plan_id) AND o.action='planRouteSet'
  AND r.pending_operation_id IS NULL AND r.exposure_mode='edge' AND r.dns_mode='manual'
  AND r.selected_group_id=sqlc.arg(group_id) AND r.route_generation=sqlc.arg(base_generation)::bigint;

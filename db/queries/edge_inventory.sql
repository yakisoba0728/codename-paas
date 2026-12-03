-- name: ReadRoutes :many
SELECT r.id, coalesce(r.name::text, r.id::text)::text AS name, r.created_at, r.updated_at,
    r.route_generation::bigint AS route_generation, r.observed_generation::bigint AS observed_generation, r.last_probe_at, r.certificate_expires_at,
    r.pending_change, r.pending_operation_id, r.pending_exposure_mode, r.pending_tunnel_id,
    r.tls_termination, r.application_id, s.name::text AS service,
    r.host::text, r.port_name::text, r.exposure_mode, r.tunnel_id, r.dns_mode, r.account_id,
    r.routing_mode, ARRAY(SELECT g.group_id FROM route_groups g WHERE g.org_id=r.org_id AND g.route_id=r.id
        AND g.group_id<>r.selected_group_id ORDER BY g.group_id)::uuid[] AS other_groups, r.selected_group_id,
    (SELECT jsonb_agg(jsonb_strip_nulls(jsonb_build_object('phase', d.phase,
              'managed', left(d.desired_value,253), 'observed', left(d.observed_value,253),
              'origin', (SELECT host(a) FROM unnest(r.approved_origin_addresses) a WHERE host(a)=d.desired_value LIMIT 1)))
            ORDER BY d.record_type, d.remote_record_id)
     FROM dns_records d WHERE (d.org_id,d.route_id)=(r.org_id,r.id))::jsonb AS dns_records
FROM routes r
JOIN services s ON (s.org_id,s.project_id,s.environment_id,s.application_id,s.id) =
    (r.org_id,r.project_id,r.environment_id,r.application_id,r.service_id)
WHERE r.org_id = $1 AND r.project_id = $2 AND r.environment_id = $3
    AND (sqlc.narg(id)::uuid IS NULL OR r.id = sqlc.narg(id))
    AND (sqlc.narg(application_id)::uuid IS NULL OR r.application_id = sqlc.narg(application_id))
    AND (sqlc.narg(service)::text IS NULL OR s.name::text = sqlc.narg(service))
    AND (sqlc.narg(group_id)::uuid IS NULL OR r.selected_group_id = sqlc.narg(group_id) OR EXISTS (
        SELECT 1 FROM route_groups g WHERE g.org_id=r.org_id AND g.route_id=r.id AND g.group_id=sqlc.narg(group_id)))
    AND r.created_at <= sqlc.arg(as_of)
    AND (sqlc.narg(before_id)::uuid IS NULL OR (r.created_at,r.id) > (sqlc.narg(before_time)::timestamptz,sqlc.narg(before_id)))
ORDER BY r.created_at, r.id LIMIT sqlc.arg(page_limit);

-- name: ReadPendingRoute :one
SELECT p.subject_id, p.created_at, p.typed_input, c.token, c.issued_at, c.expires_at
FROM change_plans p
JOIN route_dns_challenges c ON c.org_id=p.org_id AND c.host::text=p.typed_input->'spec'->>'host'
WHERE (p.org_id,p.project_id,p.environment_id)=(sqlc.arg(org_id),sqlc.arg(project_id),sqlc.arg(environment_id))
    AND p.subject_id=sqlc.arg(route_id) AND p.action='planRouteSet' AND p.base_generation=0
    AND p.phase IN ('Ready','AwaitingApproval') AND p.typed_input->'spec'->'dns'->>'mode'='manual'
    AND p.created_at<=sqlc.arg(as_of) AND p.expires_at>now() AND c.expires_at>now()
    AND NOT EXISTS (SELECT FROM host_reservations h WHERE (h.org_id,h.host)=(c.org_id,c.host))
ORDER BY p.created_at DESC,p.id DESC LIMIT 1;

-- name: ReadTunnels :many
SELECT id, coalesce(name::text, id::text)::text AS name, created_at, updated_at,
    generation::bigint, observed_generation::bigint, phase, remote_id, group_id, account_id, last_checked_at, connector_count
FROM tunnels
WHERE org_id = $1 AND (sqlc.narg(id)::uuid IS NULL OR id = sqlc.narg(id))
    AND (sqlc.narg(group_id)::uuid IS NULL OR group_id = sqlc.narg(group_id))
    AND created_at <= sqlc.arg(as_of)
    AND (sqlc.narg(before_id)::uuid IS NULL OR (created_at,id) > (sqlc.narg(before_time)::timestamptz,sqlc.narg(before_id)))
ORDER BY created_at, id LIMIT sqlc.arg(page_limit);

-- name: ReadProviderAccounts :many
SELECT a.id, a.name::text, a.created_at, a.updated_at, a.generation::bigint, a.provider_type, a.provider_account_id,
    a.credential_version_id, a.scope_verified_at, a.active, a.scope_check_outcome, a.scope_checked_at,
    coalesce(a.requested_zone_refs, ARRAY(SELECT z.zone_id FROM provider_zones z WHERE (z.org_id,z.account_id)=(a.org_id,a.id) ORDER BY z.zone_id))::text[] AS zones,
    coalesce(a.requested_tags, ARRAY(SELECT t.tag FROM provider_tailnet_tags t WHERE (t.org_id,t.account_id)=(a.org_id,a.id) ORDER BY t.tag))::text[] AS tags
FROM provider_accounts a
WHERE a.org_id = $1 AND (sqlc.narg(id)::uuid IS NULL OR a.id = sqlc.narg(id))
    AND a.created_at <= sqlc.arg(as_of)
    AND (sqlc.narg(before_id)::uuid IS NULL OR (a.created_at,a.id) > (sqlc.narg(before_time)::timestamptz,sqlc.narg(before_id)))
ORDER BY a.created_at, a.id LIMIT sqlc.arg(page_limit);

-- name: ReadNotificationChannels :many
SELECT c.id, c.name::text, c.created_at, c.generation::bigint, c.event_types,
    d.created_at AS delivery_at, coalesce(d.outcome,'')::text AS outcome
FROM notification_channels c
LEFT JOIN LATERAL (
    SELECT d.created_at, d.outcome FROM notification_deliveries d
    WHERE (d.org_id,d.channel_id)=(c.org_id,c.id) ORDER BY d.created_at DESC,d.id DESC LIMIT 1
) d ON true
WHERE c.org_id = $1 AND (sqlc.narg(id)::uuid IS NULL OR c.id = sqlc.narg(id))
    AND c.created_at <= sqlc.arg(as_of)
    AND (sqlc.narg(before_id)::uuid IS NULL OR (c.created_at,c.id) > (sqlc.narg(before_time)::timestamptz,sqlc.narg(before_id)))
ORDER BY c.created_at, c.id LIMIT sqlc.arg(page_limit);

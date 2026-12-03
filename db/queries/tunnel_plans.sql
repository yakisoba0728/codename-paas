-- name: TunnelPlanSubject :one
SELECT t.id,coalesce(t.name::text,t.id::text)::text AS name,t.group_id,t.account_id,
    t.generation::bigint,t.observed_generation::bigint,t.phase,t.remote_id,t.connector_version_id,v.secret_id,t.delete_operation_id,
    EXISTS (SELECT FROM routes r WHERE r.org_id=t.org_id AND (r.tunnel_id=t.id OR r.pending_tunnel_id=t.id))::boolean AS has_routes,
    EXISTS (SELECT FROM provider_tunnel_work w JOIN operations o ON (o.org_id,o.id)=(w.org_id,w.operation_id)
        WHERE (w.org_id,w.tunnel_id)=(t.org_id,t.id) AND o.finished_at IS NULL)::boolean AS active_work
FROM tunnels t LEFT JOIN secret_versions v ON (v.org_id,v.id)=(t.org_id,t.connector_version_id)
WHERE t.org_id=sqlc.arg(org_id) AND (t.id=sqlc.narg(id)::uuid OR t.group_id=sqlc.narg(group_id)::uuid
    OR coalesce(t.name::text,t.id::text)=sqlc.narg(name)::text);

-- name: ReadTunnelPlanAccount :one
SELECT a.generation::bigint AS generation, a.provider_account_id,a.credential_version_id,v.secret_id
FROM provider_accounts a JOIN secret_versions v ON (v.org_id,v.id)=(a.org_id,a.credential_version_id)
JOIN secret_refs r ON (r.org_id,r.id)=(v.org_id,v.secret_id)
WHERE a.org_id=$1 AND a.id=$2 AND a.provider_type='cloudflare' AND a.active AND a.scope_verified_at IS NOT NULL
    AND v.revoked_at IS NULL AND r.archived_at IS NULL AND NOT r.needs_review AND r.project_id IS NULL;

-- name: HasDockerEdgeGroup :one
SELECT EXISTS (SELECT FROM placement_groups g JOIN servers s ON (s.org_id,s.id)=(g.org_id,g.edge_server_id)
    WHERE g.org_id=$1 AND g.id=$2 AND g.runtime='docker' AND s.decommissioned_at IS NULL
        AND EXISTS (SELECT FROM placement_group_targets p JOIN targets t ON (t.org_id,t.id)=(p.org_id,p.target_id)
            WHERE (p.org_id,p.group_id)=(g.org_id,g.id) AND t.server_id=g.edge_server_id)) AS valid;

-- name: CreateTunnelDesired :execrows
INSERT INTO tunnels (org_id,id,name,group_id,account_id,phase)
VALUES (sqlc.arg(org_id),sqlc.arg(id),sqlc.arg(name)::text::dns_label,sqlc.arg(group_id),sqlc.arg(account_id),'Pending');

-- name: AdvanceTunnelDesired :execrows
UPDATE tunnels t SET generation=generation+1,updated_at=statement_timestamp(),
    delete_operation_id=CASE WHEN o.action='planTunnelDelete' THEN o.id ELSE t.delete_operation_id END
FROM operations o
WHERE (t.org_id,t.id)=(o.org_id,o.subject_id) AND t.org_id=sqlc.arg(org_id)
    AND o.plan_id=sqlc.arg(plan_id) AND o.action IN ('planTunnelConnect','planTunnelRotate','planTunnelDelete')
    AND t.generation=sqlc.arg(base_generation)::bigint AND t.delete_operation_id IS NULL;

-- name: EnsureTunnelConnectorSecret :exec
INSERT INTO secret_refs(org_id,id,secret_key,platform_generated,delivery_mode)
VALUES ($1,$2,$3,true,'file') ON CONFLICT (org_id,id) DO NOTHING;

-- name: SaveTunnelWork :execrows
INSERT INTO provider_tunnel_work(org_id,operation_id,tunnel_id,account_id,account_generation,tunnel_generation,compromised,material,previous_version_id)
SELECT o.org_id,o.id,o.subject_id,sqlc.arg(account_id),sqlc.arg(account_generation)::bigint,
    sqlc.arg(tunnel_generation)::bigint,sqlc.arg(compromised),sqlc.narg(material)::jsonb,sqlc.narg(previous_version_id)
FROM operations o WHERE o.org_id=sqlc.arg(org_id) AND o.plan_id=sqlc.arg(plan_id)
    AND o.scope_kind='organization' AND o.action IN ('planTunnelConnect','planTunnelRotate','planTunnelDelete');

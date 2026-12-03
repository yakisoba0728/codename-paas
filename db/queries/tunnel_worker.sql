-- name: LoadTunnelWork :one
SELECT o.action,o.plan_digest::bytea,o.finished_at,o.phase AS operation_phase,
    w.tunnel_id,w.account_id,w.compromised,w.connections_retired,w.material,w.tunnel_generation::bigint,
    t.group_id,t.remote_id,t.connector_version_id,coalesce(t.phase,'')::text AS tunnel_phase,coalesce(t.generation::bigint,0::bigint)::bigint AS current_generation,
    a.provider_account_id,a.credential_version_id,v.secret_id,sp.key_id,sp.ciphertext,
    (a.active AND a.generation=w.account_generation AND v.id IS NOT NULL AND sr.id IS NOT NULL AND sp.version_id IS NOT NULL)::boolean AS account_current,
    (o.policy_generation=z.policy_generation AND (o.action='planTunnelDelete' OR NOT i.issuance_locked))::boolean AS policy_current,
    auth.principal_user_id,auth.principal_token_id,
    (auth.principal_user_id IS NOT NULL AND EXISTS (
        SELECT FROM memberships m WHERE (m.org_id,m.user_id)=(o.org_id,auth.principal_user_id)
            AND m.role='admin' AND m.revoked_at IS NULL
    ) AND (auth.principal_token_id IS NULL OR EXISTS (
        SELECT FROM api_tokens t JOIN organizations org ON org.id=t.org_id
        WHERE (t.org_id,t.id)=(o.org_id,auth.principal_token_id)
          AND t.kind='ai' AND t.project_id IS NULL AND t.environment_id IS NULL AND t.application_id IS NULL
          AND t.revoked_at IS NULL AND t.expires_at>clock_timestamp() AND t.trust_generation=o.trust_generation
          AND 'providers:write'=ANY(t.scope_names) AND 'routes'=ANY(t.toolsets) AND NOT org.ai_write_disabled
    )))::boolean AS principal_valid,
    EXISTS (SELECT FROM routes r WHERE r.org_id=t.org_id AND (r.tunnel_id=t.id OR r.pending_tunnel_id=t.id))::boolean AS has_routes
FROM provider_tunnel_work w
JOIN operations o ON (o.org_id,o.id)=(w.org_id,w.operation_id)
JOIN change_plans p ON (p.org_id,p.id,p.plan_digest)=(o.org_id,o.plan_id,o.plan_digest)
JOIN organizations z ON z.id=o.org_id
JOIN installations i ON i.id=z.installation_id
JOIN provider_accounts a ON (a.org_id,a.id)=(w.org_id,w.account_id)
LEFT JOIN operation_authorizations auth ON (auth.org_id,auth.operation_id)=(o.org_id,o.id)
LEFT JOIN tunnels t ON (t.org_id,t.id)=(w.org_id,w.tunnel_id)
LEFT JOIN secret_versions v ON (v.org_id,v.id)=(a.org_id,a.credential_version_id) AND v.purpose='provider-cloudflare' AND v.revoked_at IS NULL
LEFT JOIN secret_refs sr ON (sr.org_id,sr.id)=(v.org_id,v.secret_id) AND sr.archived_at IS NULL AND NOT sr.needs_review
LEFT JOIN secret_payloads sp ON (sp.org_id,sp.version_id,sp.purpose)=(v.org_id,v.id,v.purpose)
WHERE w.org_id=$1 AND w.operation_id=$2
    AND o.action IN ('planTunnelConnect','planTunnelRotate','planTunnelDelete') AND p.phase='Applied';

-- name: StartTunnelWork :execrows
UPDATE tunnels SET phase=sqlc.arg(phase),last_checked_at=statement_timestamp()
WHERE (org_id,id,generation)=(sqlc.arg(org_id),sqlc.arg(id),sqlc.arg(generation)::bigint);

-- name: RecordTunnelRemote :execrows
UPDATE tunnels SET remote_id=sqlc.arg(remote_id)
WHERE (org_id,id,generation)=(sqlc.arg(org_id),sqlc.arg(id),sqlc.arg(generation)::bigint)
    AND (remote_id IS NULL OR remote_id=sqlc.arg(remote_id));

-- name: FinishTunnelWork :execrows
UPDATE tunnels SET phase=sqlc.arg(phase),observed_generation=generation,
    connector_count=sqlc.arg(connector_count),last_checked_at=statement_timestamp()
WHERE (org_id,id,generation)=(sqlc.arg(org_id),sqlc.arg(id),sqlc.arg(generation)::bigint);

-- name: FinalizeDeletedTunnel :execrows
DELETE FROM tunnels t USING provider_tunnel_work w, operations o
WHERE (w.org_id,w.operation_id)=(o.org_id,o.id) AND (t.org_id,t.id)=(w.org_id,w.tunnel_id)
    AND t.org_id=sqlc.arg(org_id) AND o.id=sqlc.arg(operation_id) AND o.action='planTunnelDelete' AND o.phase='Succeeded'
    AND t.phase='Deleted' AND t.observed_generation=w.tunnel_generation AND t.delete_operation_id=o.id
    AND NOT EXISTS (SELECT FROM routes r WHERE r.org_id=t.org_id AND (r.tunnel_id=t.id OR r.pending_tunnel_id=t.id));

-- name: RecordTunnelConnectionsRetired :execrows
UPDATE provider_tunnel_work SET connections_retired=true
WHERE org_id=$1 AND operation_id=$2 AND compromised;

-- name: RevokePriorTunnelCredential :exec
UPDATE secret_versions v SET revoked_at=statement_timestamp()
FROM provider_tunnel_work w JOIN operations o ON (o.org_id,o.id)=(w.org_id,w.operation_id)
WHERE (v.org_id,v.id)=(w.org_id,w.previous_version_id) AND v.purpose='connector' AND v.revoked_at IS NULL
    AND w.org_id=sqlc.arg(org_id) AND o.id=sqlc.arg(operation_id)
    AND o.action IN ('planTunnelConnect','planTunnelRotate','planTunnelDelete') AND o.phase='Succeeded';

-- name: ReadTunnelConnectorTarget :one
SELECT g.edge_server_id
FROM placement_groups g JOIN servers s ON (s.org_id,s.id)=(g.org_id,g.edge_server_id)
WHERE g.org_id=$1 AND g.id=$2 AND g.runtime='docker' AND s.decommissioned_at IS NULL
    AND NOT s.isolation_degraded AND 'edge'=ANY(s.roles)
    AND EXISTS (SELECT FROM placement_group_targets p JOIN targets t ON (t.org_id,t.id)=(p.org_id,p.target_id)
        WHERE (p.org_id,p.group_id)=(g.org_id,g.id) AND t.server_id=s.id);

-- name: ReadTunnelConnectorCredential :one
SELECT v.secret_id,p.key_id,p.ciphertext
FROM tunnels t
JOIN secret_versions v ON (v.org_id,v.id,v.purpose)=(t.org_id,t.connector_version_id,'connector') AND v.revoked_at IS NULL
JOIN secret_refs r ON (r.org_id,r.id)=(v.org_id,v.secret_id) AND r.archived_at IS NULL AND NOT r.needs_review
JOIN secret_payloads p ON (p.org_id,p.version_id,p.purpose)=(v.org_id,v.id,v.purpose)
WHERE t.org_id=sqlc.arg(org_id) AND t.id=sqlc.arg(tunnel_id) AND t.generation=sqlc.arg(generation)::bigint
    AND t.connector_version_id=sqlc.arg(version_id);

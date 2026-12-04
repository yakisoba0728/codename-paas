-- name: ReadFleetServers :many
SELECT s.id, s.name::text AS name, s.roles::text[] AS roles, s.network_provider, s.private_address, s.labels,
       s.generation::bigint AS generation, s.created_at, s.updated_at, s.open_tailnet_accepted, s.isolation_degraded, s.last_seen_at, s.decommissioned_at
FROM servers s
WHERE s.org_id = sqlc.arg(org_id)
  AND (sqlc.narg(id)::uuid IS NULL OR s.id = sqlc.narg(id))
  AND (sqlc.narg(after_id)::uuid IS NULL OR s.id > sqlc.narg(after_id))
  AND (sqlc.narg(role)::agent_role IS NULL OR sqlc.narg(role) = ANY(s.roles))
  AND (sqlc.narg(runtime)::runtime_kind IS NULL OR sqlc.narg(runtime) = 'docker')
  AND (sqlc.narg(group_id)::uuid IS NULL OR EXISTS (
      SELECT 1 FROM targets t JOIN placement_group_targets g ON g.org_id = t.org_id AND g.target_id = t.id
      WHERE t.org_id = s.org_id AND t.server_id = s.id AND g.group_id = sqlc.narg(group_id)
  ))
ORDER BY s.id LIMIT sqlc.arg(page_limit);

-- name: ReadFleetClusters :many
SELECT c.id, c.name::text AS name, c.distribution, c.generation::bigint AS generation, c.created_at, c.updated_at,
       t.capabilities, c.decommissioned_at, EXISTS (
           SELECT 1 FROM cluster_bindings b WHERE b.org_id = c.org_id AND b.cluster_id = c.id
               AND b.verified_at IS NOT NULL AND c.decommissioned_at IS NULL
       ) AS verified
FROM clusters c
LEFT JOIN targets t ON t.org_id = c.org_id AND t.cluster_id = c.id
WHERE c.org_id = sqlc.arg(org_id)
  AND (sqlc.narg(id)::uuid IS NULL OR c.id = sqlc.narg(id))
  AND (sqlc.narg(after_id)::uuid IS NULL OR c.id > sqlc.narg(after_id))
ORDER BY c.id LIMIT sqlc.arg(page_limit);

-- name: ReadFleetTargets :many
SELECT t.id, t.runtime, t.server_id, t.cluster_id, t.generation::bigint AS generation, t.created_at, t.updated_at, t.capabilities,
       coalesce(s.name::text, c.name::text)::text AS target_name
FROM targets t
LEFT JOIN servers s ON s.org_id = t.org_id AND s.id = t.server_id
LEFT JOIN clusters c ON c.org_id = t.org_id AND c.id = t.cluster_id
WHERE t.org_id = sqlc.arg(org_id)
  AND (sqlc.narg(id)::uuid IS NULL OR t.id = sqlc.narg(id))
  AND (sqlc.narg(after_id)::uuid IS NULL OR t.id > sqlc.narg(after_id))
  AND (sqlc.narg(runtime)::runtime_kind IS NULL OR t.runtime = sqlc.narg(runtime))
ORDER BY t.id LIMIT sqlc.arg(page_limit);

-- name: ReadFleetAgents :many
SELECT a.id, a.enrollment_generation::bigint AS generation, a.public_key_fingerprint::bytea AS fingerprint, a.approved_at, a.last_seen_at, a.revoked_at,
       t.server_id, t.cluster_id,
       (SELECT max(c.expires_at)::timestamptz FROM agent_certificates c
        WHERE c.org_id = a.org_id AND c.agent_id = a.id AND c.enrollment_generation = a.enrollment_generation
          AND c.revoked_at IS NULL)::timestamptz AS certificate_expires_at,
       jsonb_build_object('id', quarantine.incident_id, 'detectedAt', quarantine.detected_at,
           'previousFingerprint', encode(quarantine.previous_certificate_fingerprint, 'hex'), 'previousAddress', host(quarantine.previous_remote_address),
           'newFingerprint', encode(quarantine.incoming_certificate_fingerprint, 'hex'), 'newAddress', host(quarantine.incoming_remote_address)) AS quarantine
FROM agents a JOIN targets t ON t.org_id = a.org_id AND t.id = a.target_id
LEFT JOIN agent_identity_quarantines AS quarantine
    ON (quarantine.org_id, quarantine.agent_id, quarantine.trust_generation, quarantine.enrollment_generation)
       = (a.org_id, a.id, a.trust_generation, a.enrollment_generation) AND quarantine.released_at IS NULL
    AND EXISTS (SELECT FROM memberships member WHERE member.org_id = a.org_id
                AND member.user_id = codename.tenant_subject() AND member.role = 'admin' AND member.revoked_at IS NULL)
WHERE a.org_id = sqlc.arg(org_id)
  AND (sqlc.narg(id)::uuid IS NULL OR a.id = sqlc.narg(id))
  AND (sqlc.narg(after_id)::uuid IS NULL OR a.id > sqlc.narg(after_id))
  AND (sqlc.narg(target_id)::uuid IS NULL OR t.id = sqlc.narg(target_id))
  AND (sqlc.narg(role)::agent_role IS NULL OR sqlc.narg(role)::agent_role = ANY(a.approved_roles))
ORDER BY a.id LIMIT sqlc.arg(page_limit);

-- name: ReadFleetGroups :many
SELECT g.id, g.name::text AS name, g.runtime, coalesce(g.region::text, '')::text AS region, g.edge_server_id, g.generation::bigint AS generation, g.created_at, g.updated_at,
       ARRAY(SELECT coalesce(t.server_id, t.cluster_id)
             FROM placement_group_targets m JOIN targets t ON t.org_id = m.org_id AND t.id = m.target_id
             WHERE m.org_id = g.org_id AND m.group_id = g.id ORDER BY m.target_id)::uuid[] AS members
FROM placement_groups g
WHERE g.org_id = sqlc.arg(org_id)
  AND (sqlc.narg(id)::uuid IS NULL OR g.id = sqlc.narg(id))
  AND (sqlc.narg(after_id)::uuid IS NULL OR g.id > sqlc.narg(after_id))
  AND (sqlc.narg(runtime)::runtime_kind IS NULL OR g.runtime = sqlc.narg(runtime))
ORDER BY g.id LIMIT sqlc.arg(page_limit);

-- name: ReadFleetAssignments :many
SELECT a.id, a.placement_id, a.slot, a.server_id, a.created_at, a.observed_at, a.retired_at, p.generation::bigint AS generation,
       r.cpu_millicores, r.memory_bytes
FROM assignments a
JOIN placements p ON p.org_id = a.org_id AND p.id = a.placement_id
JOIN runtime_reservations r ON r.org_id = a.org_id AND r.target_id = a.target_id AND r.id = a.reservation_id
WHERE a.org_id = sqlc.arg(org_id) AND a.project_id = sqlc.arg(project_id) AND a.environment_id = sqlc.arg(environment_id)
  AND (sqlc.narg(id)::uuid IS NULL OR a.id = sqlc.narg(id))
  AND (sqlc.narg(after_id)::uuid IS NULL OR a.id > sqlc.narg(after_id))
  AND (sqlc.narg(group_id)::uuid IS NULL OR a.group_id = sqlc.narg(group_id))
  AND (sqlc.narg(target_id)::uuid IS NULL OR a.target_id = sqlc.narg(target_id))
ORDER BY a.id LIMIT sqlc.arg(page_limit);

-- name: ReadFleetEnrollments :many
SELECT e.id, e.generation::bigint AS generation, e.csr_fingerprint::bytea AS fingerprint, e.expires_at,
       CASE WHEN e.phase = 'Pending' AND e.expires_at <= now() THEN 'Expired'
            WHEN e.revoked_at IS NOT NULL THEN 'Denied'
            ELSE e.phase END::text AS phase,
       t.server_id, t.cluster_id,
       jsonb_build_object('id', quarantine.incident_id, 'detectedAt', quarantine.detected_at,
           'previousFingerprint', encode(quarantine.previous_certificate_fingerprint, 'hex'), 'previousAddress', host(quarantine.previous_remote_address),
           'newFingerprint', encode(quarantine.incoming_certificate_fingerprint, 'hex'), 'newAddress', host(quarantine.incoming_remote_address)) AS quarantine
FROM enrollments e JOIN targets t ON t.org_id = e.org_id AND t.id = e.target_id
LEFT JOIN agents a ON (a.org_id, a.id, a.trust_generation) = (e.org_id, e.agent_id, e.trust_generation)
LEFT JOIN agent_identity_quarantines AS quarantine
    ON (quarantine.org_id, quarantine.agent_id, quarantine.trust_generation, quarantine.enrollment_generation)
        = (a.org_id, a.id, a.trust_generation, a.enrollment_generation) AND quarantine.released_at IS NULL
    AND EXISTS (SELECT FROM memberships member WHERE member.org_id = a.org_id
                AND member.user_id = codename.tenant_subject() AND member.role = 'admin' AND member.revoked_at IS NULL)
WHERE e.org_id = sqlc.arg(org_id) AND e.csr_fingerprint IS NOT NULL
  AND (sqlc.narg(id)::uuid IS NULL OR e.id = sqlc.narg(id))
  AND (sqlc.narg(after_id)::uuid IS NULL OR e.id > sqlc.narg(after_id))
ORDER BY e.id LIMIT sqlc.arg(page_limit);

-- name: FleetOrganizationPolicy :one
SELECT policy_generation::bigint FROM organizations WHERE id = $1 AND installation_id = $2;

-- name: LockFleetEnrollment :one
SELECT generation::bigint, phase, csr_fingerprint::bytea AS fingerprint,
       trust_generation::bigint, expires_at, revoked_at, agent_id,
       coalesce(consumed_at IS NOT NULL AND csr_fingerprint = sha256(csr_der)
                AND delivery_public_key IS NOT NULL, false)::boolean AS submitted
FROM enrollments WHERE org_id = $1 AND id = $2 FOR UPDATE;

-- name: InsertFleetEnrollmentDecision :exec
INSERT INTO enrollment_decisions (org_id, enrollment_id, approver_id, mfa_at, mfa_challenge_id, csr_fingerprint)
VALUES ($1, $2, $3, $4, $5, sqlc.arg(csr_fingerprint)::bytea);

-- name: ApproveFleetEnrollment :execrows
UPDATE enrollments SET phase = 'Approved', request_approved_by = sqlc.arg(approver),
    request_approved_at = sqlc.arg(approved_at), generation = generation + 1
WHERE org_id = sqlc.arg(org_id) AND id = sqlc.arg(id) AND phase = 'Pending';

-- name: ResolveFleetServer :one
SELECT id FROM servers WHERE org_id = $1 AND name = sqlc.arg(name)::text;

-- name: ResolveFleetCluster :one
SELECT id FROM clusters WHERE org_id = $1 AND name = sqlc.arg(name)::text;

-- name: ResolveFleetGroup :one
SELECT id FROM placement_groups WHERE org_id = $1 AND name = sqlc.arg(name)::text;

-- name: FleetServerReview :one
SELECT id, name::text AS name, generation::bigint AS generation, decommissioned_at, roles::text[] AS roles, network_provider, private_address, labels,
    provider_account_id, open_tailnet_accepted,
    ARRAY(SELECT id FROM assignments WHERE org_id = s.org_id AND server_id = s.id AND retired_at IS NULL ORDER BY id)::uuid[] AS assignments,
    ARRAY(SELECT id FROM volume_claims WHERE org_id = s.org_id AND server_id = s.id ORDER BY id)::uuid[] AS claims,
    ARRAY(SELECT r.route_id FROM route_groups r JOIN placement_groups g ON g.org_id = r.org_id AND g.id = r.group_id
          WHERE g.org_id = s.org_id AND g.edge_server_id = s.id ORDER BY r.route_id)::uuid[] AS routes,
    ARRAY(SELECT a.id FROM agents a JOIN targets t ON t.org_id = a.org_id AND t.id = a.target_id
           WHERE t.org_id = s.org_id AND t.server_id = s.id AND a.revoked_at IS NULL ORDER BY a.id)::uuid[] AS live_agents,
    ARRAY(SELECT e.id FROM enrollments e JOIN targets t ON t.org_id = e.org_id AND t.id = e.target_id
           WHERE t.org_id = s.org_id AND t.server_id = s.id AND e.revoked_at IS NULL AND e.expires_at > now()
               AND e.phase IN ('Pending', 'Approved') AND e.agent_id IS NULL ORDER BY e.id)::uuid[] AS live_enrollments
FROM servers s WHERE s.org_id = $1 AND s.id = $2;

-- name: FleetClusterReview :one
SELECT generation::bigint AS generation, distribution, decommissioned_at
FROM clusters WHERE org_id = $1 AND id = $2;

-- name: FleetClusterBindingConflict :one
SELECT EXISTS(SELECT FROM cluster_bindings
WHERE org_id = sqlc.arg(org_id) AND cluster_id = sqlc.arg(cluster_id) AND
    (environment_id = sqlc.arg(environment_id) OR namespace = sqlc.arg(namespace)::text))::boolean;

-- name: FleetGroupMember :one
SELECT t.id, t.generation::bigint AS generation FROM targets t
LEFT JOIN servers s ON s.org_id = t.org_id AND s.id = t.server_id
WHERE t.org_id = sqlc.arg(org_id) AND t.runtime = sqlc.arg(runtime)::runtime_kind
    AND coalesce(t.server_id, t.cluster_id) = sqlc.arg(subject_id)::uuid
    AND s.decommissioned_at IS NULL;

-- name: FleetGroupAssignments :many
SELECT id, target_id FROM assignments WHERE org_id = $1 AND group_id = $2 AND retired_at IS NULL ORDER BY id;

-- name: FleetTailnetProvider :one
SELECT generation::bigint FROM provider_accounts
WHERE org_id = $1 AND id = $2 AND provider_type = 'tailscale' AND active;

-- name: InsertFleetServer :exec
INSERT INTO servers (org_id, id, name, roles, network_provider, private_address, labels, provider_account_id, open_tailnet_accepted)
VALUES (sqlc.arg(org_id), sqlc.arg(id), sqlc.arg(name)::text, sqlc.arg(roles)::text[]::agent_role[],
    sqlc.arg(network_provider), sqlc.narg(private_address), sqlc.arg(labels), sqlc.narg(provider_account_id), sqlc.arg(open_tailnet_accepted));

-- name: UpdateFleetServer :execrows
UPDATE servers SET name = sqlc.arg(name)::text, roles = sqlc.arg(roles)::text[]::agent_role[], network_provider = sqlc.arg(network_provider),
    private_address = sqlc.narg(private_address), labels = sqlc.arg(labels), provider_account_id = sqlc.narg(provider_account_id),
    open_tailnet_accepted = sqlc.arg(open_tailnet_accepted), generation = generation + 1, updated_at = clock_timestamp()
WHERE org_id = sqlc.arg(org_id) AND id = sqlc.arg(id) AND decommissioned_at IS NULL;

-- name: DecommissionFleetServer :execrows
UPDATE servers SET decommissioned_at = now(), generation = generation + 1, updated_at = now()
WHERE org_id = $1 AND id = $2 AND decommissioned_at IS NULL;

-- name: InsertFleetServerTarget :exec
INSERT INTO targets (org_id, id, runtime, server_id) VALUES ($1, $2, 'docker', $3);

-- name: TouchFleetServerTarget :exec
UPDATE targets SET generation = generation + 1, updated_at = clock_timestamp() WHERE org_id = $1 AND server_id = $2;

-- name: InsertFleetCluster :exec
INSERT INTO clusters (org_id, id, name, distribution) VALUES ($1, $2, $3, $4);

-- name: InsertFleetClusterTarget :exec
INSERT INTO targets (org_id, id, runtime, cluster_id) VALUES ($1, $2, 'kubernetes', $3);

-- name: TouchFleetCluster :execrows
UPDATE clusters SET generation = generation + 1, updated_at = clock_timestamp() WHERE org_id = $1 AND id = $2 AND decommissioned_at IS NULL;

-- name: InsertFleetClusterBinding :exec
INSERT INTO cluster_bindings (org_id, project_id, environment_id, cluster_id, namespace, gateway_namespace, gateway_name, gateway_listener)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8);

-- name: InsertFleetGroup :exec
INSERT INTO placement_groups (org_id, id, name, runtime, region, edge_server_id)
VALUES ($1, $2, $3, $4, $5, $6);

-- name: UpdateFleetGroup :execrows
UPDATE placement_groups SET runtime = sqlc.arg(runtime), region = sqlc.narg(region), edge_server_id = sqlc.narg(edge_server_id),
    generation = generation + 1, updated_at = clock_timestamp() WHERE org_id = sqlc.arg(org_id) AND id = sqlc.arg(id);

-- name: DeleteFleetGroupMembers :exec
DELETE FROM placement_group_targets WHERE org_id = $1 AND group_id = $2 AND NOT (target_id = ANY(sqlc.arg(keep)::uuid[]));

-- name: AddFleetGroupMember :exec
INSERT INTO placement_group_targets (org_id, group_id, target_id, runtime)
VALUES ($1, $2, $3, $4) ON CONFLICT (org_id, group_id, target_id) DO NOTHING;

-- name: ReadFleetPlacementContext :one
SELECT g.id AS group_id, g.runtime, g.generation::bigint AS basis_generation, s.availability,
    coalesce(p.id, s.id)::uuid AS placement_id, p.server_pin,
    ARRAY(SELECT v.server_id FROM service_volume_mounts m JOIN volume_claims v ON v.org_id = m.org_id AND v.id = m.claim_id
          WHERE m.org_id = s.org_id AND m.service_id = s.id ORDER BY v.id)::uuid[] AS volume_servers
FROM services s
JOIN placement_group_grants a ON a.org_id = s.org_id AND a.environment_id = s.environment_id AND a.group_id = sqlc.arg(group_id)
JOIN placement_groups g ON g.org_id = a.org_id AND g.id = a.group_id
LEFT JOIN placements p ON p.org_id = s.org_id AND p.service_id = s.id AND p.group_id = g.id
WHERE s.org_id = sqlc.arg(org_id) AND s.project_id = sqlc.arg(project_id) AND s.environment_id = sqlc.arg(environment_id)
    AND s.application_id = sqlc.arg(application_id) AND s.name = sqlc.arg(service_name)::text
ORDER BY p.id LIMIT 1;

-- name: ReadFleetPlacementCandidates :many
SELECT t.id, t.server_id, t.cluster_id, s.labels, t.capabilities, s.isolation_degraded,
    coalesce(s.decommissioned_at,c.decommissioned_at)::timestamptz AS decommissioned_at,
    coalesce(s.roles @> ARRAY['workload']::agent_role[], false)::boolean AS workload_role,
    EXISTS (SELECT FROM cluster_bindings b
            WHERE b.org_id = t.org_id AND b.cluster_id = t.cluster_id AND b.environment_id = sqlc.arg(environment_id)
                AND b.verified_at IS NOT NULL AND c.decommissioned_at IS NULL) AS cluster_verified,
    EXISTS (SELECT FROM agents active JOIN organizations o ON o.id = active.org_id
            JOIN installations i ON i.id = o.installation_id
            WHERE active.org_id = t.org_id AND active.target_id = t.id AND active.approved_at IS NOT NULL
                AND active.revoked_at IS NULL AND active.trust_generation = i.trust_generation
                AND active.last_seen_at > now() - interval '60 seconds'
                AND (CASE t.runtime WHEN 'docker' THEN 'workload' ELSE 'cluster-connector' END)::agent_role = ANY(active.approved_roles)
                AND EXISTS (SELECT FROM agent_certificates c WHERE c.org_id = active.org_id AND c.agent_id = active.id
                             AND c.enrollment_generation = active.enrollment_generation AND c.trust_generation = active.trust_generation
                             AND c.revoked_at IS NULL AND c.expires_at > now())) AS connected
FROM placement_group_targets m
JOIN targets t ON t.org_id = m.org_id AND t.id = m.target_id
LEFT JOIN servers s ON s.org_id = t.org_id AND s.id = t.server_id
LEFT JOIN clusters c ON c.org_id = t.org_id AND c.id = t.cluster_id
WHERE m.org_id = sqlc.arg(org_id) AND m.group_id = sqlc.arg(group_id)
ORDER BY t.id LIMIT 101;

-- name: ReadFleetPlacementSlots :many
SELECT a.slot, a.target_id, a.server_id,
    coalesce(observed.serving_revision_id <> desired.revision_id, false)::boolean AS needs_replacement
FROM assignments a
LEFT JOIN LATERAL (
    SELECT r.revision_id
    FROM release_placements rp JOIN releases r ON r.org_id = rp.org_id AND r.id = rp.release_id
    WHERE rp.org_id = a.org_id AND rp.placement_id = a.placement_id
    ORDER BY r.created_at DESC, r.id DESC LIMIT 1
) desired ON true
LEFT JOIN LATERAL (
    SELECT state.serving_revision_id FROM release_target_states state
    WHERE state.org_id = a.org_id AND state.placement_id = a.placement_id AND state.target_id = a.target_id
        AND state.serving_revision_id IS NOT NULL
    ORDER BY state.observed_at DESC, state.release_id DESC LIMIT 1
) observed ON true
WHERE a.org_id = sqlc.arg(org_id) AND a.placement_id = sqlc.arg(placement_id) AND a.retired_at IS NULL
ORDER BY a.slot;

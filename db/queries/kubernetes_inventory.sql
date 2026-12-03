-- name: VerifyKubernetesInventoryAuthority :one
SELECT c.certificate_chain_der,
       (CASE
         WHEN a.target_id <> sqlc.arg(target_id) THEN 'worker-target'
         WHEN a.enrollment_generation <> sqlc.arg(enrollment_generation)::bigint
           OR a.trust_generation <> sqlc.arg(trust_generation)::bigint
           OR a.trust_generation <> i.trust_generation THEN 'worker-generation'
         WHEN c.serial IS NULL OR c.revoked_at IS NOT NULL
           OR c.expires_at <= statement_timestamp() OR c.issued_at > statement_timestamp() THEN 'worker-certificate'
         ELSE ''
       END)::text AS rejection
FROM agents a
JOIN targets t ON t.org_id = a.org_id AND t.id = a.target_id
JOIN organizations o ON o.id = a.org_id
JOIN installations i ON i.id = o.installation_id
LEFT JOIN agent_certificates c ON c.org_id = a.org_id AND c.agent_id = a.id
    AND c.enrollment_generation = a.enrollment_generation AND c.trust_generation = a.trust_generation
    AND c.serial = sqlc.arg(certificate_serial)
WHERE a.org_id = sqlc.arg(org_id) AND a.id = sqlc.arg(agent_id)
    AND t.runtime = 'kubernetes' AND a.approved_roles @> ARRAY['cluster-connector']::agent_role[]
    AND a.approved_at IS NOT NULL AND a.revoked_at IS NULL;

-- name: SaveKubernetesInventory :exec
INSERT INTO kubernetes_node_inventory
    (org_id, target_id, agent_id, enrollment_generation, trust_generation, certificate_serial, generation, observed_at, nodes, signed_report)
VALUES (sqlc.arg(org_id), sqlc.arg(target_id), sqlc.arg(agent_id), sqlc.arg(enrollment_generation)::bigint,
    sqlc.arg(trust_generation)::bigint, sqlc.arg(certificate_serial), sqlc.arg(generation)::bigint, sqlc.arg(observed_at), sqlc.arg(nodes), sqlc.arg(signed_report))
ON CONFLICT (org_id, target_id) DO UPDATE SET
    agent_id = excluded.agent_id, enrollment_generation = excluded.enrollment_generation,
    trust_generation = excluded.trust_generation, certificate_serial = excluded.certificate_serial,
    generation = excluded.generation, observed_at = excluded.observed_at,
    nodes = excluded.nodes, signed_report = excluded.signed_report
WHERE (kubernetes_node_inventory.trust_generation, kubernetes_node_inventory.observed_at)
    < (excluded.trust_generation, excluded.observed_at);

-- name: ReadKubernetesInventory :many
SELECT inventory.target_id, inventory.nodes
FROM kubernetes_node_inventory inventory
JOIN placement_group_targets member ON member.org_id = inventory.org_id AND member.target_id = inventory.target_id
JOIN agents a ON a.org_id = inventory.org_id AND a.id = inventory.agent_id AND a.target_id = inventory.target_id
JOIN organizations o ON o.id = inventory.org_id
JOIN installations i ON i.id = o.installation_id
WHERE inventory.org_id = sqlc.arg(org_id) AND member.group_id = sqlc.arg(group_id) AND member.runtime = 'kubernetes'
    AND inventory.observed_at >= sqlc.arg(fresh_after)
    AND inventory.enrollment_generation = a.enrollment_generation AND inventory.trust_generation = a.trust_generation
    AND inventory.trust_generation = i.trust_generation AND a.revoked_at IS NULL AND a.approved_at IS NOT NULL
    AND a.approved_roles @> ARRAY['cluster-connector']::agent_role[]
    AND EXISTS (SELECT FROM agent_certificates c WHERE c.org_id = a.org_id AND c.agent_id = a.id
        AND c.enrollment_generation = a.enrollment_generation AND c.trust_generation = a.trust_generation
        AND c.serial = inventory.certificate_serial AND c.issued_at <= statement_timestamp()
        AND c.revoked_at IS NULL AND c.expires_at > statement_timestamp());

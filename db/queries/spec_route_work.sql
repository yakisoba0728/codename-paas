-- name: BindSpecRouteWork :execrows
INSERT INTO spec_route_work(org_id,operation_id,step_no,route_id,route_generation,desired)
SELECT o.org_id,o.id,sqlc.arg(step_no)::integer,r.id,sqlc.arg(route_generation)::bigint,d.value->'spec'
FROM operations o
JOIN change_plans p ON (p.org_id,p.id,p.plan_digest)=(o.org_id,o.plan_id,o.plan_digest)
JOIN routes r ON (r.org_id,r.project_id,r.environment_id)=(o.org_id,o.project_id,o.environment_id)
JOIN LATERAL jsonb_array_elements(p.typed_input->'documents') AS d(value)
    ON d.value->>'kind'='Route' AND d.value->>'name'=coalesce(r.name::text,r.id::text)
WHERE o.org_id=sqlc.arg(org_id) AND o.plan_id=sqlc.arg(plan_id) AND r.id=sqlc.arg(route_id)
    AND p.phase='Applied' AND o.phase='Queued' AND o.action IN ('planSpecApply','planImportBundle')
    AND r.route_generation=sqlc.arg(base_generation)::bigint;

-- name: MarkNewSpecRoutePending :execrows
UPDATE routes r SET pending_operation_id=w.operation_id,pending_change='dns-change'
FROM spec_route_work w
WHERE (r.org_id,r.id,r.route_generation)=(w.org_id,w.route_id,w.route_generation)
    AND w.org_id=sqlc.arg(org_id) AND w.route_id=sqlc.arg(route_id)
    AND w.operation_id=(SELECT o.id FROM operations o WHERE o.org_id=w.org_id AND o.plan_id=sqlc.arg(plan_id))
    AND r.pending_operation_id IS NULL;

-- name: ReadSpecRouteDelivery :one
SELECT w.desired,w.route_id,w.route_generation::bigint,o.project_id,o.environment_id,o.plan_digest::bytea,
    (o.finished_at IS NOT NULL OR o.phase='Held')::boolean AS terminal,
    coalesce(o.trust_generation=sqlc.arg(trust_generation)::bigint AND o.trust_generation=i.trust_generation
      AND o.policy_generation=e.policy_generation AND o.cancel_requested_at IS NULL
      AND NOT (i.restore_locked OR i.upgrade_failed_locked OR i.issuance_locked)
      AND r.pending_operation_id=o.id AND r.route_generation=w.route_generation,false)::boolean AS current,
    p.id AS plan_id
FROM spec_route_work w
JOIN operations o ON (o.org_id,o.id)=(w.org_id,w.operation_id)
JOIN change_plans p ON (p.org_id,p.id,p.plan_digest)=(o.org_id,o.plan_id,o.plan_digest)
JOIN organizations z ON z.id=o.org_id
JOIN environments e ON (e.org_id,e.project_id,e.id)=(o.org_id,o.project_id,o.environment_id)
JOIN installations i ON i.id=z.installation_id
LEFT JOIN routes r ON (r.org_id,r.project_id,r.environment_id,r.id)=(o.org_id,o.project_id,o.environment_id,w.route_id)
WHERE w.org_id=sqlc.arg(org_id) AND w.operation_id=sqlc.arg(operation_id) AND w.step_no=sqlc.arg(step_no)
    AND p.phase='Applied' AND (p.project_id,p.environment_id,p.action)=(o.project_id,o.environment_id,o.action)
    AND o.scope_kind='environment' AND o.authority='managed'
    AND o.action IN ('planSpecApply','planImportBundle');

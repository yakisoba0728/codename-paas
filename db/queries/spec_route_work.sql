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

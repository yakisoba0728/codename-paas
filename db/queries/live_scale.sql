-- name: ReadLiveScaleBoundary :one
SELECT p.id, g.runtime::text AS runtime, s.availability,
    COALESCE(st.active_revision_id, '00000000-0000-0000-0000-000000000000'::uuid)::uuid AS revision,
    EXISTS (SELECT FROM operations o WHERE o.org_id = p.org_id AND o.subject_kind = 'Application'
        AND o.subject_id = p.application_id AND o.finished_at IS NULL)::boolean AS in_progress,
    (SELECT count(DISTINCT t.id) FROM placement_group_targets gt
      JOIN targets t ON t.org_id = gt.org_id AND t.id = gt.target_id
      JOIN agents a ON a.org_id = t.org_id AND a.target_id = t.id
      WHERE gt.org_id = p.org_id AND gt.group_id = p.group_id
        AND a.revoked_at IS NULL AND a.approved_at IS NOT NULL)::bigint AS ready_targets
FROM placements p
JOIN placement_groups g ON g.org_id = p.org_id AND g.id = p.group_id
JOIN services s ON s.org_id = p.org_id AND s.id = p.service_id
LEFT JOIN release_placement_states st ON st.org_id = p.org_id AND st.placement_id = p.id
WHERE p.org_id = sqlc.arg(org_id) AND p.application_id = sqlc.arg(app_id) AND p.id = sqlc.arg(placement_id);

-- name: SaveLiveScaleSpec :execrows
UPDATE applications SET spec = sqlc.arg(spec), spec_digest = sqlc.arg(spec_digest)
WHERE org_id = sqlc.arg(org_id) AND id = sqlc.arg(app_id) AND generation = sqlc.arg(generation)::bigint AND archived_at IS NULL;

-- name: ApprovedLiveScaleStillCurrent :one
SELECT EXISTS (
    SELECT FROM operations o
    JOIN change_plans plan ON plan.org_id = o.org_id AND plan.id = o.plan_id AND plan.plan_digest = o.plan_digest
    JOIN releases r ON r.org_id = o.org_id AND r.id = o.release_id AND r.application_id = o.subject_id
    JOIN applications a ON a.org_id = r.org_id AND a.id = r.application_id
    JOIN release_placements rp ON rp.org_id = r.org_id AND rp.release_id = r.id
    JOIN placements p ON p.org_id = rp.org_id AND p.id = rp.placement_id
    JOIN services svc ON svc.org_id = p.org_id AND svc.id = p.service_id
    JOIN operation_steps step ON step.org_id = o.org_id AND step.operation_id = o.id AND step.step_no = sqlc.arg(step_no)
    JOIN placement_group_targets gt ON gt.org_id = p.org_id AND gt.group_id = p.group_id AND gt.target_id = step.target_id
    JOIN agents agent ON agent.org_id = step.org_id AND agent.id = step.agent_id AND agent.target_id = gt.target_id
    WHERE o.org_id = sqlc.arg(org_id) AND o.id = sqlc.arg(operation_id) AND o.action = 'planAppScale'
      AND o.project_id = a.project_id AND o.environment_id = a.environment_id
      AND o.cancel_requested_at IS NULL AND o.finished_at IS NULL AND o.phase <> 'Held'
      AND plan.phase = 'Applied' AND r.revision_id = sqlc.arg(revision_id)
      AND a.archived_at IS NULL AND r.generation = a.generation AND r.generation - 1 = plan.base_generation
      AND p.id = sqlc.arg(placement_id) AND p.id::text = plan.typed_input->>'placementRef'
      AND p.desired_replicas::text = plan.typed_input->>'replicas' AND svc.availability = 'replicated'
      AND agent.revoked_at IS NULL AND agent.approved_at IS NOT NULL AND agent.trust_generation = o.trust_generation
);

-- name: AuditLiveScaleSettlement :exec
INSERT INTO audit_events (org_id, public_id, subject_actor, operation_id, plan_id, request_id, action, result, safe_fields)
SELECT o.org_id, gen_random_uuid(), o.actor_id, o.id, o.plan_id, o.id, 'operation.scale',
       CASE WHEN o.phase = 'Succeeded' THEN 'completed' ELSE 'failed' END,
       jsonb_build_object('phase', o.phase::text, 'releaseRef', o.release_id)
FROM operations o
WHERE o.org_id = sqlc.arg(org_id) AND o.id = sqlc.arg(id) AND o.action = 'planAppScale' AND o.finished_at IS NOT NULL;

-- name: IssueRestartOrdinal :one
UPDATE placements AS placement
SET issued_restart_ordinal = placement.issued_restart_ordinal + 1
WHERE placement.org_id = sqlc.arg(org_id) AND placement.project_id = sqlc.arg(project_id)
  AND placement.environment_id = sqlc.arg(environment_id) AND placement.application_id = sqlc.arg(application_id)
  AND placement.id = sqlc.arg(placement_id) AND placement.generation = sqlc.arg(generation)::bigint
  AND placement.desired_replicas > 0 AND placement.issued_restart_ordinal = sqlc.arg(previous_ordinal)::bigint
  AND NOT EXISTS (
      SELECT FROM operations op
      JOIN change_plans plan ON (plan.org_id, plan.id) = (op.org_id, op.plan_id)
      WHERE (op.org_id, op.project_id, op.environment_id, op.subject_id) =
          (placement.org_id, placement.project_id, placement.environment_id, placement.application_id)
        AND op.plan_id IS DISTINCT FROM sqlc.narg(exclude_plan)::uuid
        AND op.phase NOT IN ('Succeeded', 'Failed', 'Cancelled', 'PartiallyApplied')
        AND (
            EXISTS (SELECT FROM release_placements rp
                    WHERE (rp.org_id, rp.release_id, rp.placement_id) = (op.org_id, op.release_id, placement.id))
            OR (op.release_id IS NULL AND op.action = 'planAppDeploy' AND
                (NOT (plan.typed_input ? 'placementRefs') OR plan.typed_input->'placementRefs' ? placement.id::text))
            OR (op.action = 'planAppRestart' AND EXISTS (
                SELECT FROM jsonb_array_elements(plan.sanitized_diff->0->'Changes') AS target
                WHERE target->>'Placement' = placement.id::text
            ))
        )
  )
RETURNING placement.issued_restart_ordinal::bigint;

-- name: RecordRestartOrdinal :execrows
UPDATE release_target_states AS state
SET applied_restart_ordinal = sqlc.arg(restart_ordinal)::bigint,
    observed_generation = sqlc.arg(generation)::bigint,
    observed_at = sqlc.arg(observed_at)
WHERE state.org_id = sqlc.arg(org_id) AND state.project_id = sqlc.arg(project_id)
  AND state.environment_id = sqlc.arg(environment_id) AND state.application_id = sqlc.arg(application_id)
  AND state.release_id = sqlc.arg(release_id) AND state.placement_id = sqlc.arg(placement_id)
  AND state.target_id = sqlc.arg(target_id) AND state.serving_revision_id = sqlc.arg(revision_id)
  AND state.applied_restart_ordinal = sqlc.arg(previous_ordinal)::bigint
  AND state.observed_generation < sqlc.arg(generation)::bigint
  AND sqlc.arg(restart_ordinal)::bigint > state.applied_restart_ordinal
  AND EXISTS (
      SELECT FROM placements
      WHERE placements.org_id = state.org_id AND placements.id = state.placement_id
        AND placements.issued_restart_ordinal = sqlc.arg(restart_ordinal)::bigint
  );

-- name: ReadRestartTargets :many
SELECT p.id AS placement_id, p.generation::bigint, p.desired_replicas,
    p.issued_restart_ordinal::bigint, svc.name::text AS service_name, svc.availability,
    g.runtime::text, st.target_id, st.serving_revision_id, st.applied_restart_ordinal::bigint,
    st.release_id, st.observed_generation::bigint,
    ((g.runtime = 'docker' AND COALESCE(t.capabilities->'rollout.restart' = 'true'::jsonb, false))
       OR EXISTS (
            SELECT FROM agents a
            JOIN agent_progress_checkpoints c ON (c.org_id,c.agent_id,c.enrollment_generation,c.trust_generation)
                = (a.org_id,a.id,a.enrollment_generation,a.trust_generation)
            WHERE (a.org_id,a.target_id) = (t.org_id,t.id)
                AND a.approved_at IS NOT NULL AND a.revoked_at IS NULL
                AND a.approved_roles=CASE g.runtime
                    WHEN 'docker' THEN ARRAY['workload']::agent_role[]
                    WHEN 'kubernetes' THEN ARRAY['cluster-connector']::agent_role[]
                END
                AND (c.restart_capable OR (g.runtime = 'docker' AND c.docker_workload_capable))
                AND c.docker_workload_lease_until > statement_timestamp()
        )
    )::boolean AS restart_capable,
    (svc.spec ? 'fixedPort')::boolean AS fixed_port,
    EXISTS (SELECT FROM service_volume_mounts m WHERE (m.org_id, m.service_id) = (svc.org_id, svc.id)) AS has_volume
FROM placements p
JOIN services svc ON (svc.org_id, svc.id) = (p.org_id, p.service_id)
JOIN placement_groups g ON (g.org_id, g.id) = (p.org_id, p.group_id)
JOIN release_placement_states active ON (active.org_id, active.placement_id) = (p.org_id, p.id)
JOIN LATERAL (
    SELECT DISTINCT ON (s.target_id) s.target_id, s.serving_revision_id, s.applied_restart_ordinal, s.release_id, s.observed_generation
    FROM release_target_states s
    JOIN releases r ON (r.org_id, r.id) = (s.org_id, s.release_id)
    WHERE (s.org_id, s.placement_id) = (p.org_id, p.id)
        AND s.serving_revision_id = active.active_revision_id AND s.phase = 'Ready'
    ORDER BY s.target_id, r.generation DESC, s.observed_at DESC NULLS LAST, s.release_id
) st ON true
JOIN placement_group_targets gt ON (gt.org_id, gt.group_id, gt.target_id) = (g.org_id, g.id, st.target_id)
JOIN targets t ON (t.org_id, t.id) = (gt.org_id, gt.target_id)
WHERE p.org_id = $1 AND p.project_id = $2 AND p.environment_id = $3 AND p.application_id = $4
    AND (sqlc.narg(placement_id)::uuid IS NULL OR p.id = sqlc.narg(placement_id))
    AND (sqlc.arg(service_name)::text = '' OR svc.name = sqlc.arg(service_name))
    AND EXISTS (SELECT FROM agents a WHERE (a.org_id, a.target_id) = (t.org_id, t.id)
        AND a.approved_at IS NOT NULL AND a.revoked_at IS NULL)
ORDER BY p.id, st.target_id LIMIT 501;

-- name: SyncRestartOperation :execrows
UPDATE operations SET phase = sqlc.arg(phase)::text::operation_phase, reason = sqlc.narg(reason),
    finished_at = CASE WHEN sqlc.arg(terminal)::boolean THEN clock_timestamp() ELSE NULL END
WHERE org_id = $1 AND id = $2 AND action = 'planAppRestart' AND release_id IS NULL AND finished_at IS NULL
    AND phase <> 'Cancelling' AND (phase <> 'Held' OR reason = 'result-unknown') AND cancel_requested_at IS NULL;

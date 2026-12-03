-- name: IssueRestartOrdinal :one
UPDATE placements
SET issued_restart_ordinal = issued_restart_ordinal + 1
WHERE org_id = sqlc.arg(org_id) AND project_id = sqlc.arg(project_id)
  AND environment_id = sqlc.arg(environment_id) AND application_id = sqlc.arg(application_id)
  AND id = sqlc.arg(placement_id) AND generation = sqlc.arg(generation)::bigint
  AND desired_replicas > 0 AND issued_restart_ordinal = sqlc.arg(previous_ordinal)::bigint
RETURNING issued_restart_ordinal::bigint;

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
    COALESCE(t.capabilities->'rollout.restart' = 'true'::jsonb, false)::boolean AS restart_capable,
    (svc.spec ? 'fixedPort')::boolean AS fixed_port,
    EXISTS (SELECT FROM service_volume_mounts m WHERE (m.org_id, m.service_id) = (svc.org_id, svc.id)
        AND NOT m.read_only) AS single_writer
FROM placements p
JOIN services svc ON (svc.org_id, svc.id) = (p.org_id, p.service_id)
JOIN placement_groups g ON (g.org_id, g.id) = (p.org_id, p.group_id)
JOIN release_placement_states active ON (active.org_id, active.placement_id) = (p.org_id, p.id)
JOIN LATERAL (
    SELECT DISTINCT ON (s.target_id) s.target_id, s.serving_revision_id, s.applied_restart_ordinal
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

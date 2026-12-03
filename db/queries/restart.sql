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

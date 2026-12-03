-- name: ReadReservationPlacement :one
SELECT p.application_id, p.group_id, pg.generation::bigint AS group_generation
FROM placements p
JOIN placement_groups pg ON pg.org_id = p.org_id AND pg.id = p.group_id
JOIN operations o ON o.org_id = p.org_id AND o.subject_id = p.application_id
JOIN change_plans review ON review.org_id = o.org_id AND review.id = o.plan_id
WHERE p.org_id = $1 AND p.project_id = $2 AND p.environment_id = $3 AND p.id = $4
    AND o.id = $5 AND (review.sanitized_diff -> 0 -> 'Intent' -> 'Placements') ? p.id::text
    AND p.archived_at IS NULL AND o.release_id IS NOT NULL AND pg.runtime = 'docker'
    AND o.cancel_requested_at IS NULL AND o.finished_at IS NULL AND o.phase <> 'Held';

-- name: ReadAssignmentReservations :many
SELECT a.id, a.slot, a.target_id, a.server_id, a.reservation_id, r.cpu_millicores, r.memory_bytes
FROM assignments a JOIN runtime_reservations r ON r.org_id = a.org_id AND r.id = a.reservation_id
WHERE a.org_id = $1 AND a.placement_id = $2 AND a.retired_at IS NULL AND r.released_at IS NULL
ORDER BY a.slot;

-- name: ReadPlacementCapacities :many
SELECT t.id, t.server_id,
    coalesce(sum(r.cpu_millicores), 0)::bigint AS cpu_in_use, coalesce(sum(r.memory_bytes), 0)::bigint AS memory_in_use
FROM placement_group_targets pg
JOIN targets t ON t.org_id = pg.org_id AND t.id = pg.target_id
LEFT JOIN runtime_reservations r ON r.org_id = t.org_id AND r.target_id = t.id AND r.released_at IS NULL
WHERE pg.org_id = $1 AND pg.group_id = $2 AND t.runtime = 'docker'
GROUP BY t.id, t.server_id ORDER BY t.id;

-- name: ReadActiveClaimAssignments :many
SELECT p.id AS placement_id, c.claim_id, a.server_id, a.target_id
FROM placements p
JOIN service_volume_mounts c ON c.org_id = p.org_id AND c.service_id = p.service_id
JOIN assignments a ON a.org_id = p.org_id AND a.placement_id = p.id AND a.retired_at IS NULL
WHERE p.org_id = $1 AND p.environment_id = $2;

-- name: InsertSlotReservation :exec
INSERT INTO runtime_reservations (org_id, target_id, id, cpu_millicores, memory_bytes)
VALUES ($1, $2, $3, $4, $5);

-- name: IncreaseSlotReservation :execrows
UPDATE runtime_reservations SET cpu_millicores = cpu_millicores + sqlc.arg(cpu)::bigint,
    memory_bytes = memory_bytes + sqlc.arg(memory)::bigint
WHERE org_id = $1 AND id = $2 AND target_id = $3 AND released_at IS NULL;

-- name: InsertReservedAssignment :exec
INSERT INTO assignments (org_id, project_id, environment_id, application_id, id, placement_id, group_id,
    slot, server_id, target_id, reservation_id)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11);

-- name: ReadReservationPlan :one
SELECT payload FROM domain_events
WHERE org_id = $1 AND project_id = $2 AND environment_id = $3
    AND event_type = 'example.codename.release.reservation' AND source = $4;

-- name: InsertReservationPlan :exec
INSERT INTO domain_events (org_id, project_id, environment_id, id, event_type, source, occurred_at, payload)
VALUES ($1, $2, $3, gen_random_uuid(), 'example.codename.release.reservation', $4, clock_timestamp(), $5);

-- name: PromoteReplacementReservation :execrows
UPDATE runtime_reservations stable SET cpu_millicores = candidate.cpu_millicores, memory_bytes = candidate.memory_bytes
FROM assignments slot, runtime_reservations candidate
WHERE stable.org_id = $1 AND stable.id = sqlc.arg(active_reservation) AND stable.released_at IS NULL
    AND slot.org_id = stable.org_id AND slot.id = sqlc.arg(assignment_id) AND slot.retired_at IS NULL
    AND slot.reservation_id = stable.id
    AND candidate.org_id = stable.org_id AND candidate.id = sqlc.arg(temporary_reservation)
    AND candidate.target_id = stable.target_id AND candidate.released_at IS NULL;

-- name: ReleaseReplacementReservation :execrows
UPDATE runtime_reservations SET released_at = clock_timestamp()
WHERE org_id = $1 AND id = $2 AND target_id = $3 AND released_at IS NULL;

-- name: ReplacementAlreadyReleased :one
SELECT (released_at IS NOT NULL)::boolean FROM runtime_reservations WHERE org_id = $1 AND id = $2 AND target_id = $3;

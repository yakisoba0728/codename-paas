-- name: CheckLogSelection :one
SELECT EXISTS (
    SELECT FROM applications a
    WHERE a.org_id = sqlc.arg(org_id) AND a.project_id = sqlc.arg(project_id) AND a.environment_id = sqlc.arg(environment_id)
    AND a.id = sqlc.arg(app_id) AND (a.archived_at IS NULL OR sqlc.narg(operation_id)::uuid IS NOT NULL)
    AND (sqlc.arg(service_filter)::text = '' OR EXISTS (
        SELECT FROM services s WHERE s.org_id = a.org_id AND s.application_id = a.id AND s.name::text = sqlc.arg(service_filter)
    ))
    AND (sqlc.narg(release_id)::uuid IS NULL OR EXISTS (
        SELECT FROM releases r WHERE r.org_id = a.org_id AND r.application_id = a.id AND r.id = sqlc.narg(release_id)
    ))
) AS found;


-- name: StreamBounds :one
SELECT coalesce(max(e.position), 0)::bigint AS head,
       coalesce(max(e.position) FILTER (WHERE e.log_id IS NOT NULL AND l.id IS NULL), 0)::bigint AS floor
FROM observation_stream_entries e
LEFT JOIN logs l ON l.org_id = e.org_id AND l.id = e.log_id
    AND l.observed_at >= clock_timestamp() - interval '7 days'
LEFT JOIN operations o ON o.org_id = e.org_id AND o.id = e.operation_id
LEFT JOIN services s ON s.org_id = e.org_id AND s.id = e.service_id
WHERE e.org_id = sqlc.arg(org_id)
AND e.project_id IS NOT DISTINCT FROM sqlc.narg(project_id)::uuid
AND e.environment_id IS NOT DISTINCT FROM sqlc.narg(environment_id)::uuid
AND (sqlc.narg(operation_id)::uuid IS NULL OR e.operation_id = sqlc.narg(operation_id))
AND (e.phase IS NOT NULL AND sqlc.narg(operation_id)::uuid IS NOT NULL
     OR sqlc.arg(include_logs)::boolean AND e.log_id IS NOT NULL AND e.application_id = sqlc.narg(app_id)::uuid
        AND (sqlc.narg(release_id)::uuid IS NULL OR o.release_id = sqlc.narg(release_id))
        AND (sqlc.arg(service_filter)::text = '' OR s.name::text = sqlc.arg(service_filter)))
AND e.observed_at >= sqlc.arg(from_at)::timestamptz
AND (sqlc.narg(until_at)::timestamptz IS NULL OR e.observed_at < sqlc.narg(until_at));

-- name: ReadStreamEntry :one
SELECT e.position, e.operation_id, e.phase, e.observed_at, o.release_id,
       coalesce(l.stream_type, '')::text AS stream_type, coalesce(l.safe_text, '')::text AS safe_text,
       coalesce(s.name::text, '')::text AS service_name,
       coalesce(g.reason, '')::text AS gap_reason, (e.log_id IS NOT NULL AND l.id IS NULL)::boolean AS lost
FROM observation_stream_entries e
LEFT JOIN logs l ON l.org_id = e.org_id AND l.id = e.log_id
    AND l.observed_at >= clock_timestamp() - interval '7 days'
LEFT JOIN operations o ON o.org_id = e.org_id AND o.id = e.operation_id
LEFT JOIN services s ON s.org_id = e.org_id AND s.id = e.service_id
LEFT JOIN LATERAL (
    -- A spool gap has no application identity. Attribute it only when both adjacent logs share their complete scope.
    SELECT gap.reason FROM log_gaps gap JOIN logs before_gap
    ON before_gap.org_id = gap.org_id AND before_gap.agent_id = gap.agent_id AND before_gap.spool_epoch = gap.spool_epoch
    AND before_gap.spool_offset = gap.start_offset - 1
    WHERE gap.org_id = l.org_id AND gap.agent_id = l.agent_id AND gap.spool_epoch = l.spool_epoch
    AND gap.end_offset = l.spool_offset AND before_gap.application_id = l.application_id
    AND before_gap.service_id IS NOT DISTINCT FROM l.service_id AND before_gap.operation_id IS NOT DISTINCT FROM l.operation_id
    LIMIT 1
) g ON true
WHERE e.org_id = sqlc.arg(org_id)
AND e.project_id IS NOT DISTINCT FROM sqlc.narg(project_id)::uuid
AND e.environment_id IS NOT DISTINCT FROM sqlc.narg(environment_id)::uuid
AND (sqlc.narg(operation_id)::uuid IS NULL OR e.operation_id = sqlc.narg(operation_id))
AND (e.phase IS NOT NULL AND sqlc.narg(operation_id)::uuid IS NOT NULL
     OR sqlc.arg(include_logs)::boolean AND e.log_id IS NOT NULL AND e.application_id = sqlc.narg(app_id)::uuid
        AND (sqlc.narg(release_id)::uuid IS NULL OR o.release_id = sqlc.narg(release_id))
        AND (sqlc.arg(service_filter)::text = '' OR s.name::text = sqlc.arg(service_filter)))
AND e.observed_at >= sqlc.arg(from_at)::timestamptz
AND (sqlc.narg(until_at)::timestamptz IS NULL OR e.observed_at < sqlc.narg(until_at))
AND e.position BETWEEN sqlc.arg(min_position)::bigint AND sqlc.arg(max_position)::bigint
ORDER BY e.position LIMIT 1;

-- name: StreamOperationFinished :one
SELECT (finished_at IS NOT NULL)::boolean AS finished FROM operations WHERE org_id = sqlc.arg(org_id) AND id = sqlc.arg(operation_id);

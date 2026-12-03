-- name: ReadAuditHistory :many
SELECT a.public_id, a.subject_actor, coalesce(a.plan_id, o.plan_id)::uuid AS plan_id,
       a.request_id, a.action, a.result, a.occurred_at, a.safe_fields
FROM audit_events a
LEFT JOIN operations o ON o.org_id = a.org_id AND o.id = a.operation_id
WHERE a.org_id = sqlc.arg(org_id)
AND (sqlc.arg(action_filter)::text = '' OR a.action = sqlc.arg(action_filter))
AND (sqlc.narg(from_at)::timestamptz IS NULL OR a.occurred_at >= sqlc.narg(from_at))
AND (sqlc.narg(until_at)::timestamptz IS NULL OR a.occurred_at < sqlc.narg(until_at))
AND (sqlc.narg(before_at)::timestamptz IS NULL OR (a.occurred_at, a.public_id) < (sqlc.narg(before_at), sqlc.narg(before_id)::uuid))
ORDER BY a.occurred_at DESC, a.public_id DESC LIMIT sqlc.arg(page_limit);

-- name: ReadTokenHistory :many
SELECT id, kind, project_id, environment_id, scope_names, expires_at, revoked_at FROM (
    SELECT id, kind, project_id, environment_id, scope_names, expires_at, revoked_at
    FROM api_tokens a WHERE a.org_id = sqlc.arg(org_id)
    UNION ALL
    SELECT id, 'confirmation', project_id, environment_id, NULL::text[], expires_at, revoked_at
    FROM confirmation_tokens c WHERE c.org_id = sqlc.arg(org_id)
    UNION ALL
    SELECT id, 'enrollment', NULL::uuid, NULL::uuid, NULL::text[], expires_at, revoked_at
    FROM enrollments n WHERE n.org_id = sqlc.arg(org_id)
) AS tokens
WHERE (sqlc.arg(kind_filter)::text = '' OR kind = sqlc.arg(kind_filter))
AND (sqlc.narg(before_at)::timestamptz IS NULL
     OR (expires_at, id, kind) < (sqlc.narg(before_at), sqlc.narg(before_id)::uuid, sqlc.arg(before_kind)::text))
ORDER BY expires_at DESC, id DESC, kind DESC LIMIT sqlc.arg(page_limit);

-- name: ReadOperationHistory :many
SELECT o.id, o.project_id, o.environment_id, o.plan_id, o.subject_id, o.subject_kind, o.action,
    o.release_id, o.phase, o.reason, o.created_at, o.finished_at, o.failure_class
FROM operations o
WHERE o.org_id = sqlc.arg(org_id)
AND (sqlc.narg(project_id)::uuid IS NULL OR o.project_id = sqlc.narg(project_id))
AND (sqlc.narg(environment_id)::uuid IS NULL OR o.environment_id = sqlc.narg(environment_id))
AND (sqlc.narg(application_id)::uuid IS NULL OR (o.subject_kind = 'Application' AND o.subject_id = sqlc.narg(application_id)))
AND (sqlc.arg(scope_filter)::text = '' OR o.scope_kind = sqlc.arg(scope_filter))
AND (cardinality(sqlc.arg(phases)::text[]) = 0 OR o.phase::text = ANY(sqlc.arg(phases)::text[]))
AND (sqlc.narg(target_id)::uuid IS NULL OR EXISTS (
    SELECT FROM release_target_states r
    JOIN targets t ON t.org_id = r.org_id AND t.id = r.target_id
    WHERE r.org_id = o.org_id AND r.release_id = o.release_id
    AND sqlc.narg(target_id) IN (r.target_id, t.server_id, t.cluster_id)
) OR EXISTS (
    SELECT FROM operation_steps s JOIN targets t ON t.org_id = s.org_id AND t.id = s.target_id
    WHERE s.org_id = o.org_id AND s.operation_id = o.id
    AND sqlc.narg(target_id) IN (s.target_id, t.server_id, t.cluster_id)
))
AND (sqlc.narg(from_at)::timestamptz IS NULL OR o.created_at >= sqlc.narg(from_at))
AND (sqlc.narg(until_at)::timestamptz IS NULL OR o.created_at < sqlc.narg(until_at))
AND (sqlc.narg(before_at)::timestamptz IS NULL
     OR (o.created_at, o.id, o.org_id) < (sqlc.narg(before_at), sqlc.narg(before_id)::uuid, sqlc.narg(before_org)::uuid))
ORDER BY o.created_at DESC, o.id DESC LIMIT sqlc.arg(page_limit);

-- name: ReadEventHistory :many
WITH events AS (
    SELECT e.org_id, e.id, e.project_id, e.environment_id, e.event_type, e.source, e.occurred_at, e.payload,
           o.release_id, o.id AS operation_id, CASE WHEN o.subject_kind = 'Application' THEN o.subject_id::text
                              WHEN e.payload->'subjectRef'->>'kind' = 'Application'
                              THEN (e.payload->'subjectRef'->>'uid') END AS application_ref
    FROM domain_events e
    LEFT JOIN operations o ON o.org_id = e.org_id AND o.id::text = e.payload->>'operationRef'
    WHERE e.org_id = sqlc.arg(org_id) AND jsonb_typeof(e.payload->'subjectRef') = 'object'
    UNION ALL
    SELECT o.org_id, md5(o.org_id::text || '/' || o.id::text || '/' || event.kind)::uuid,
           o.project_id, o.environment_id, 'example.codename.operation.' || event.kind,
           '/api/v1/operations/' || o.id::text, event.at, jsonb_build_object(
                'subjectRef', jsonb_build_object('kind', 'Operation', 'uid', o.id), 'operationRef', o.id),
           o.release_id, o.id, CASE WHEN o.subject_kind = 'Application' THEN o.subject_id::text END
    FROM operations o
    CROSS JOIN LATERAL (VALUES ('queued', o.created_at),
        (CASE o.phase WHEN 'Succeeded' THEN 'succeeded' WHEN 'Cancelled' THEN 'cancelled' ELSE 'failed' END, o.finished_at)
    ) event(kind, at)
    WHERE o.org_id = sqlc.arg(org_id) AND event.at IS NOT NULL AND NOT EXISTS (
        SELECT FROM domain_events e WHERE e.org_id = o.org_id
        AND e.payload->>'operationRef' = o.id::text AND e.event_type = 'example.codename.operation.' || event.kind
        AND jsonb_typeof(e.payload->'subjectRef') = 'object'
    )
)
SELECT id, event_type, source, occurred_at, payload FROM events e
WHERE (sqlc.narg(project_id)::uuid IS NULL OR e.project_id = sqlc.narg(project_id))
AND (sqlc.narg(environment_id)::uuid IS NULL OR e.environment_id = sqlc.narg(environment_id))
AND (sqlc.narg(application_id)::uuid IS NULL OR e.application_ref = sqlc.narg(application_id)::uuid::text)
AND (sqlc.arg(type_filter)::text = '' OR e.event_type = sqlc.arg(type_filter))
AND (sqlc.arg(scope_filter)::text = '' OR sqlc.arg(scope_filter) =
     CASE WHEN e.environment_id IS NOT NULL THEN 'environment' WHEN e.project_id IS NOT NULL THEN 'project' ELSE 'organization' END)
AND (sqlc.narg(target_id)::uuid IS NULL OR EXISTS (
    SELECT FROM release_target_states r JOIN targets t ON t.org_id = r.org_id AND t.id = r.target_id
    WHERE r.org_id = e.org_id AND r.release_id = e.release_id AND sqlc.narg(target_id) IN (r.target_id, t.server_id, t.cluster_id)
) OR EXISTS (
    SELECT FROM operation_steps s JOIN targets t ON t.org_id = s.org_id AND t.id = s.target_id
    WHERE s.org_id = e.org_id AND s.operation_id = e.operation_id
    AND sqlc.narg(target_id) IN (s.target_id, t.server_id, t.cluster_id)
))
AND (sqlc.narg(from_at)::timestamptz IS NULL OR e.occurred_at >= sqlc.narg(from_at))
AND (sqlc.narg(until_at)::timestamptz IS NULL OR e.occurred_at < sqlc.narg(until_at))
AND (sqlc.narg(before_at)::timestamptz IS NULL
     OR (e.occurred_at, e.id, e.org_id) < (sqlc.narg(before_at), sqlc.narg(before_id)::uuid, sqlc.narg(before_org)::uuid))
ORDER BY occurred_at DESC, id DESC LIMIT sqlc.arg(page_limit);

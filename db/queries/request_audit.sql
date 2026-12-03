-- name: RecordOrganizationRequestAudit :exec
INSERT INTO audit_events (org_id, public_id, subject_actor, request_id, action, result, safe_fields)
SELECT sqlc.arg(org_id), gen_random_uuid(), sqlc.narg(subject_actor), sqlc.arg(request_id),
    sqlc.arg(action), sqlc.arg(result), sqlc.arg(safe_fields)
WHERE NOT EXISTS (
    SELECT FROM audit_events WHERE org_id = sqlc.arg(org_id) AND request_id = sqlc.arg(request_id)
);

-- name: RecordInstallationAuthenticationSummaries :exec
INSERT INTO installation_audit (installation_id, request_id, action, decision, safe_fields, occurred_at)
SELECT sqlc.arg(installation_id), summary.request_id, 'authenticationFailure', 'denied', summary.safe_fields, summary.occurred_at
FROM jsonb_to_recordset(sqlc.arg(summaries)::jsonb)
    AS summary(request_id uuid, safe_fields jsonb, occurred_at timestamptz);

-- name: RecordOrganizationAuthenticationSummaries :exec
INSERT INTO audit_events (org_id, public_id, subject_actor, request_id, action, result, safe_fields, occurred_at)
SELECT sqlc.arg(org_id), gen_random_uuid(), summary.subject_actor, summary.request_id, 'authenticationFailure', 'denied',
    summary.safe_fields, summary.occurred_at
FROM jsonb_to_recordset(sqlc.arg(summaries)::jsonb)
    AS summary(request_id uuid, safe_fields jsonb, occurred_at timestamptz, subject_actor uuid);

-- name: TokenOrganizationInstallation :one
SELECT installation_id FROM organizations WHERE id = $1;
